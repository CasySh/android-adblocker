package com.example.mypain2

import android.util.Log
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.nio.channels.DatagramChannel

class DnsForwarder(
    dnsServerIp: String = "8.8.8.8",
    private val dnsPort: Int = 53,
    private val timeoutMs: Int = 2000,
    private val protectSocket: (DatagramSocket) -> Boolean
)
{
    private val dnsServer: InetAddress = InetAddress.getByName(dnsServerIp)

    fun forward(packet: ByteArray, length: Int, domain: String): ByteArray? {
        try {
            DatagramChannel.open().use { channel ->
                val socket = channel.socket()
                if (!protectSocket(socket)) {
                    Log.e("DnsForwarder", "Не удалось защитить сокет")
                    return null
                }

                val payloadOffset = (packet[0].toInt() and 0x0F) * 4 + 8
                val request = DatagramPacket(
                    packet, payloadOffset, length - payloadOffset, dnsServer, dnsPort
                )
                socket.send(request)

                socket.soTimeout = timeoutMs
                val response = DatagramPacket(ByteArray(4096), 4096)
                socket.receive(response)

                // Вот здесь возвращается не null - готовый массив байтов ответа
                return response.data.copyOf(response.length)
            }
        } catch (e: SocketTimeoutException) {
            Log.w("DnsForwarder", "Таймаут DNS для $domain")
        } catch (e: Exception) {
            Log.e("DnsForwarder", "Ошибка проксирования DNS для $domain", e)
        }
        return null
    }
}