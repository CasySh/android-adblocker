package com.example.mypain2

import android.util.Log

class DnsPacketProcessor(
    private val parser: DnsParser,
    private val blocklist: BlockList, // укажите ваш реальный тип blocklist
    private val forwarder: DnsForwarder
) {
    /**
     * Обрабатывает входящий пакет.
     * Возвращает готовый ответный IP-пакет для записи в TUN или null.
     */
    fun process(packet: ByteArray, length: Int): ByteArray? {
        val domain = parser.parsePacket(packet, length) ?: return null

        return if (blocklist.containsDomain(domain)) {
            handleBlocked(packet, length, domain)
        } else {
            handleAllowed(packet, length, domain)
        }
    }

    private fun handleBlocked(packet: ByteArray, length: Int, domain: String): ByteArray? {
        Log.d("Block", "БЛОКИРОВКА: $domain")
        val response = PacketBuilder.createBlockResponse(packet, length)
        if (response == null) {
            Log.w("NX_err", "Не удалось создать NXDOMAIN для $domain")
        } else {
            Log.d("NXDOMAIN", "Сформирован NXDOMAIN для $domain")
        }
        return response
    }

    private fun handleAllowed(packet: ByteArray, length: Int, domain: String): ByteArray? {
        Log.d("DNS", "DNS запрос: $domain")
        val dnsResponse = forwarder.forward(packet, length, domain) ?: return null

        val response = PacketBuilder.createProxyResponse(
            packet, length, dnsResponse, dnsResponse.size
        )
        if (response == null) {
            Log.w("DnsPacketProcessor", "Не удалось собрать ответ для $domain")
        }
        return response
    }
}