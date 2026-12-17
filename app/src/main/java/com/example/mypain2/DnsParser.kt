package com.example.mypain2

import java.util.Locale

object DnsParser {
    private const val IPV4 = 4
    private const val PROTOCOL_UDP = 17
    private const val PORT_DNS = 53
    private const val MIN_IPV4_HEADER_LENGTH = 20
    private const val UDP_HEADER_LENGTH = 8
    private const val DNS_HEADER_LENGTH = 12
    private const val MAX_DOMAIN_LENGTH = 255

    // Возвращает домен или null, если пакет нам не подходит
    fun parsePacket(packet: ByteArray, length: Int): String? {
        if (length < MIN_IPV4_HEADER_LENGTH || length > packet.size) return null

        val firstByte = packet[0].toInt() and 0xFF
        val version = firstByte ushr 4
        if (version != IPV4) return null

        val ipHeaderLength = (firstByte and 0x0F) * 4
        if (ipHeaderLength < MIN_IPV4_HEADER_LENGTH || ipHeaderLength > length) return null

        // Реальная длина IP-пакета из заголовка
        val ipTotalLength = ((packet[2].toInt() and 0xFF) shl 8) or (packet[3].toInt() and 0xFF)
        if (ipTotalLength < ipHeaderLength || ipTotalLength > length) return null

        // Игнорируем фрагментированные IPv4-пакеты (флаг MF или ненулевой Fragment Offset)
        val fragOffsetAndFlags = ((packet[6].toInt() and 0xFF) shl 8) or (packet[7].toInt() and 0xFF)
        if ((fragOffsetAndFlags and 0x3FFF) != 0) return null

        val protocol = packet[9].toInt() and 0xFF
        if (protocol != PROTOCOL_UDP) return null

        return readUdp(packet, ipTotalLength, ipHeaderLength)
    }

    private fun readUdp(packet: ByteArray, ipTotalLength: Int, ipHeaderLength: Int): String? {
        val indexDns = ipHeaderLength + UDP_HEADER_LENGTH
        if (indexDns > ipTotalLength) return null

        val destinationPort = ((packet[ipHeaderLength + 2].toInt() and 0xFF) shl 8) or
                (packet[ipHeaderLength + 3].toInt() and 0xFF)
        if (destinationPort != PORT_DNS) return null

        val udpLength = ((packet[ipHeaderLength + 4].toInt() and 0xFF) shl 8) or
                (packet[ipHeaderLength + 5].toInt() and 0xFF)
        if (udpLength < UDP_HEADER_LENGTH + DNS_HEADER_LENGTH) return null

        val dnsEnd = ipHeaderLength + udpLength
        if (dnsEnd > ipTotalLength) return null

        return readDns(packet, indexDns, dnsEnd)
    }

    private fun readDns(packet: ByteArray, indexDns: Int, dnsEnd: Int): String? {
        // Проверяем, что это стандартный DNS-запрос: QR == 0 (запрос) и Opcode == 0 (QUERY)
        val flagsHigh = packet[indexDns + 2].toInt() and 0xFF
        if ((flagsHigh and 0x80) != 0) return null
        if ((flagsHigh and 0x78) != 0) return null

        // Проверяем, что в пакете есть хотя бы один вопрос (QDCOUNT > 0)
        val qdCount = ((packet[indexDns + 4].toInt() and 0xFF) shl 8) or
                (packet[indexDns + 5].toInt() and 0xFF)
        if (qdCount == 0) return null

        var parseOffset = indexDns + DNS_HEADER_LENGTH
        val domainBuilder = StringBuilder()

        while (true) {
            if (parseOffset >= dnsEnd) return null

            val labelLength = packet[parseOffset].toInt() and 0xFF
            if (labelLength == 0) break

            // Принимаем только обычные метки (первые два бита == 00)
            if ((labelLength and 0xC0) != 0) return null

            parseOffset++
            if (parseOffset + labelLength > dnsEnd) return null

            val extraDot = if (domainBuilder.isNotEmpty()) 1 else 0
            if (domainBuilder.length + extraDot + labelLength > MAX_DOMAIN_LENGTH) return null

            if (extraDot == 1) domainBuilder.append('.')
            domainBuilder.append(String(packet, parseOffset, labelLength, Charsets.US_ASCII))
            parseOffset += labelLength
        }

        val domain = domainBuilder.toString().lowercase(Locale.ROOT)
        return domain.ifEmpty { null }
    }
}