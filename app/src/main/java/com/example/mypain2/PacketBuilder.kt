package com.example.mypain2

object PacketBuilder {
    private const val MIN_IP_HEADER_LENGTH = 20
    private const val UDP_HEADER_LENGTH = 8
    private const val DNS_HEADER_LENGTH = 12
    private const val MAX_IP_PACKET_SIZE = 65535
    private const val DEFAULT_TTL: Byte = 64

    // возвращает готовый ответ для заблокированного домена (NXDOMAIN) или null
    fun createBlockResponse(packet: ByteArray, length: Int): ByteArray? {
        if (length < MIN_IP_HEADER_LENGTH || length > packet.size) return null

        val ipHeaderLength = (packet[0].toInt() and 0x0F) * 4
        if (ipHeaderLength < MIN_IP_HEADER_LENGTH || ipHeaderLength + UDP_HEADER_LENGTH + DNS_HEADER_LENGTH > length) {
            return null
        }

        val response = packet.copyOf(length)
        val udpOffset = ipHeaderLength
        val dnsOffset = udpOffset + UDP_HEADER_LENGTH

        swapIpAddresses(response)
        response[8] = DEFAULT_TTL

        swapUdpPorts(response, udpOffset)

        //QR=1 Opcode=0 AA=0 TC=0 RD=1
        response[dnsOffset + 2] = 0x81.toByte()
        //Ra=1 Z=0
        // Rcode = 3 - The domain name does not exist.
        response[dnsOffset + 3] = 0x83.toByte()

        // обнуляем ANCOUNT и NSCOUNT записей никаких нет
        response[dnsOffset + 6] = 0
        response[dnsOffset + 7] = 0
        response[dnsOffset + 8] = 0
        response[dnsOffset + 9] = 0

        calculateIpChecksum(response, ipHeaderLength)

        // для UDP в IPv4 контрольную сумму можно поставить 0, контрольная сумма опциональна, не обязательна
        response[udpOffset + 6] = 0
        response[udpOffset + 7] = 0

        return response
    }

    // возвращает готовый ответ для нормального домена
    fun createProxyResponse(
        originalPacket: ByteArray,
        originalLength: Int,
        dnsResponseData: ByteArray,
        dnsResponseLength: Int
    ): ByteArray? {
        if (originalLength < MIN_IP_HEADER_LENGTH || originalLength > originalPacket.size) return null
        if (dnsResponseLength <= 0 || dnsResponseLength > dnsResponseData.size) return null

        val ipHeaderLength = (originalPacket[0].toInt() and 0x0F) * 4
        val udpOffset = ipHeaderLength
        if (ipHeaderLength < MIN_IP_HEADER_LENGTH || udpOffset + UDP_HEADER_LENGTH > originalLength) {
            return null
        }

        val newUdpLength = UDP_HEADER_LENGTH + dnsResponseLength
        val newTotalLength = ipHeaderLength + newUdpLength
        if (newTotalLength > MAX_IP_PACKET_SIZE) return null

        val response = ByteArray(newTotalLength)

        // копируем IP- и UDP-заголовки
        System.arraycopy(originalPacket, 0, response, 0, ipHeaderLength)
        System.arraycopy(originalPacket, udpOffset, response, udpOffset, UDP_HEADER_LENGTH)

        swapIpAddresses(response)
        response[8] = DEFAULT_TTL

        swapUdpPorts(response, udpOffset)

        // обновляем длину IP
        response[2] = ((newTotalLength shr 8) and 0xFF).toByte()
        response[3] = (newTotalLength and 0xFF).toByte()

        // обновляем длину UDP
        response[udpOffset + 4] = ((newUdpLength shr 8) and 0xFF).toByte()
        response[udpOffset + 5] = (newUdpLength and 0xFF).toByte()

        // копируем данные ответа
        System.arraycopy(dnsResponseData, 0, response, udpOffset + UDP_HEADER_LENGTH, dnsResponseLength)

        calculateIpChecksum(response, ipHeaderLength)

        // для UDP в IPv4 контрольную сумму можно поставить 0
        response[udpOffset + 6] = 0
        response[udpOffset + 7] = 0

        return response
    }

    private fun swapIpAddresses(packet: ByteArray) {
        for (i in 0 until 4) {
            val temp = packet[12 + i]
            packet[12 + i] = packet[16 + i]
            packet[16 + i] = temp
        }
    }

    private fun swapUdpPorts(packet: ByteArray, udpOffset: Int) {
        val tempPort1 = packet[udpOffset]
        val tempPort2 = packet[udpOffset + 1]
        packet[udpOffset] = packet[udpOffset + 2]
        packet[udpOffset + 1] = packet[udpOffset + 3]
        packet[udpOffset + 2] = tempPort1
        packet[udpOffset + 3] = tempPort2
    }

    private fun calculateIpChecksum(packet: ByteArray, ipHeaderLength: Int) {
        packet[10] = 0
        packet[11] = 0

        var sum = 0L
        var i = 0
        while (i < ipHeaderLength) {
            val word = ((packet[i].toInt() and 0xFF) shl 8) or (packet[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }

        while ((sum shr 16) > 0) {
            sum = (sum and 0xFFFF) + (sum shr 16)
        }

        val checksum = (sum.inv() and 0xFFFF).toInt()
        packet[10] = (checksum shr 8).toByte()
        packet[11] = checksum.toByte()
    }
}