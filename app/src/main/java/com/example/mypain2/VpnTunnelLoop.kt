package com.example.mypain2

import android.os.ParcelFileDescriptor
import android.util.Log
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException

class VpnTunnelLoop(
    private val processor: DnsPacketProcessor,
    private val isRunning: () -> Boolean
) {
    fun run(pfd: ParcelFileDescriptor) {
        val vpnInput = FileInputStream(pfd.fileDescriptor)
        val vpnOutput = FileOutputStream(pfd.fileDescriptor)
        val packet = ByteArray(32767)

        while (isRunning()) {
            try {
                val length = vpnInput.read(packet)
                if (length <= 0) continue

                val response = processor.process(packet, length) ?: continue
                writeResponse(vpnOutput, response)

            } catch (e: IOException) {
                if (isRunning()) Log.e("VpnTunnelLoop", "Ошибка чтения (TUN закрыт)", e)
                break
            } catch (e: Exception) {
                Log.e("VpnTunnelLoop", "Ошибка при чтении пакета", e)
                continue
            }
        }
    }

    private fun writeResponse(output: FileOutputStream, response: ByteArray) {
        try {
            output.write(response, 0, response.size)
            Log.d("VpnTunnelLoop", "Ответ отправлен в TUN, размер: ${response.size}")
        } catch (e: Exception) {
            Log.e("VpnTunnelLoop", "Ошибка записи ответа в TUN", e)
        }
    }
}