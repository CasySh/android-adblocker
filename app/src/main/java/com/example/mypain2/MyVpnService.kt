package com.example.mypain2

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.content.edit

class MyVpnService : VpnService() {
    private var vpnInterface: ParcelFileDescriptor? = null
    private var vpnThread: Thread? = null
    @Volatile
    private var isRunning = false
    private val blocklist = BlockList(this)
    companion object {
        const val ACTION_STOP = "com.example.mypain2.STOP_VPN"
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopVpn()
            return START_NOT_STICKY
        }
        Log.d("MyVpnService", "VPN service started")
        blocklist.readFileRules()
        startVpn()
        return START_STICKY
    }

    private fun startVpn() {
        // если старый поток жив - останавливаем
        if (vpnThread?.isAlive == true) {
            isRunning = false
            vpnInterface?.close()
            vpnThread?.interrupt()
        }

        val builder = Builder()
        builder.setSession("My AdBlocker VPN")
        //адрес VPN-интерфейса
        builder.addAddress("10.0.0.2", 24)
        //DNS-сервер находится по локальному адресу 10.0.0.1
        builder.addDnsServer("10.0.0.1")
        // маршрутизируем в VPN только трафик к DNS-серверу
        // весь остальной трафик идут напрямую через обычный интернет
        builder.addRoute("10.0.0.1", 32)

        val establishedInterface = builder.establish() ?: run {
            Log.e("MyVpnService", "Failed to establish VPN")
            stopSelf()
            return
        }
        vpnInterface = establishedInterface

        Log.d("MyVpnService", "VPN established successfully")
        startForeground(1, createNotification())

        getSharedPreferences("vpn_prefs", MODE_PRIVATE).edit {
            putBoolean("is_vpn_active", true) }

        isRunning = true
        vpnThread = Thread { readPackets(establishedInterface) }.apply { start() }
    }

    private fun stopVpn() {
        Log.d("MyVpnService", "Получена команда STOP")
        isRunning = false
        vpnInterface?.close()
        vpnInterface = null
        vpnThread?.interrupt()
        vpnThread = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        getSharedPreferences("vpn_prefs", MODE_PRIVATE).edit {
            putBoolean("is_vpn_active", false) }
        stopSelf()
    }

    override fun onDestroy() {
        Log.d("MyVpnService", "VPN service destroying...")
        isRunning = false
        vpnInterface?.close()
        vpnThread?.interrupt()
        super.onDestroy()
        Log.d("MyVpnService", "VPN service destroyed")
    }

    // если включили другой VPN
    override fun onRevoke() {
        Log.w("MyVpnService", "VPN был отозван системой! Останавливаем сервис.")
        stopVpn()
        super.onRevoke()
    }

    // если пользователь выключил приложение
    override fun onTaskRemoved(rootIntent: Intent?) {
        Log.d("MyVpnService", "Приложение закрыто пользователем. Останавливаем сервис.")
        stopVpn()
        super.onTaskRemoved(rootIntent)
    }

    private fun createNotification(): android.app.Notification {
        val channelId = "vpn_channel"

        // канал уведомлений для Android 8+
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                channelId,
                "VPN Service",
                NotificationManager.IMPORTANCE_LOW
            )
            val manager = getSystemService(NotificationManager::class.java)
            manager.createNotificationChannel(channel)
        }
        return NotificationCompat.Builder(this, channelId)
            .setContentTitle("AdBlocker VPN")
            .setContentText("Фильтрация рекламы активна")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .build()

    }

    private fun readPackets(pfd: ParcelFileDescriptor) {
        val forwarder = DnsForwarder(
            dnsServerIp = "8.8.8.8",
            protectSocket = { socket -> protect(socket) }
        )

        val processor = DnsPacketProcessor(
            parser = DnsParser(),
            blocklist = blocklist,
            forwarder = forwarder
        )
        val tunnelLoop = VpnTunnelLoop(
            processor = processor,
            isRunning = { isRunning }
        )

        tunnelLoop.run(pfd)
    }
}
