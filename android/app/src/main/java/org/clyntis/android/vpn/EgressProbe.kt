package org.clyntis.android.vpn

import android.net.VpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import kotlin.random.Random

object EgressProbe {
    data class Result(
        val reachable: Boolean,
        val refused: Boolean,
    )

    private val TARGETS = listOf("119.29.29.29", "223.5.5.5", "1.1.1.1")

    suspend fun probe(vpnService: VpnService): Result = coroutineScope {
        val jobs = TARGETS.flatMap { host ->
            listOf(
                async(Dispatchers.IO) { probeUdp(vpnService, host) },
                async(Dispatchers.IO) { probeTcp(vpnService, host) },
            )
        }
        val outcomes = jobs.awaitAll()
        Result(
            reachable = outcomes.any { it.first },
            refused = outcomes.any { it.second },
        )
    }

    private suspend fun probeUdp(vpnService: VpnService, host: String): Pair<Boolean, Boolean> =
        withContext(Dispatchers.IO) {
            var socket: DatagramSocket? = null
            try {
                socket = DatagramSocket()
                if (!vpnService.protect(socket)) {
                    return@withContext false to false
                }
                socket.soTimeout = 2000
                val addr = InetAddress.getByName(host)
                val txId = Random.nextInt(0x10000)
                val query = buildDnsQuery(txId)
                socket.send(DatagramPacket(query, query.size, addr, 53))
                val recvBuf = ByteArray(512)
                val reply = DatagramPacket(recvBuf, recvBuf.size)
                socket.receive(reply)
                val matched = reply.length >= 2 &&
                    ((recvBuf[0].toInt() and 0xFF) shl 8 or (recvBuf[1].toInt() and 0xFF)) == txId
                matched to false
            } catch (e: IOException) {
                val refused = e.message?.contains("EPIPE", ignoreCase = true) == true ||
                    e.message?.contains("EACCES", ignoreCase = true) == true ||
                    e.message?.contains("EPERM", ignoreCase = true) == true
                false to refused
            } catch (_: Throwable) {
                false to false
            } finally {
                runCatching { socket?.close() }
            }
        }

    private suspend fun probeTcp(vpnService: VpnService, host: String): Pair<Boolean, Boolean> =
        withContext(Dispatchers.IO) {
            var socket: Socket? = null
            try {
                socket = Socket()
                socket.bind(InetSocketAddress(0))
                if (!vpnService.protect(socket)) {
                    return@withContext false to false
                }
                socket.connect(InetSocketAddress(InetAddress.getByName(host), 53), 3000)
                true to false
            } catch (e: IOException) {
                val refused = e.message?.contains("EPIPE", ignoreCase = true) == true ||
                    e.message?.contains("EACCES", ignoreCase = true) == true ||
                    e.message?.contains("EPERM", ignoreCase = true) == true
                false to refused
            } catch (_: Throwable) {
                false to false
            } finally {
                runCatching { socket?.close() }
            }
        }

    private fun buildDnsQuery(txId: Int): ByteArray {
        return byteArrayOf(
            ((txId ushr 8) and 0xFF).toByte(),
            (txId and 0xFF).toByte(),
            0x01, 0x00, // standard query, recursion desired
            0x00, 0x01, // qdcount = 1
            0x00, 0x00, // ancount = 0
            0x00, 0x00, // nscount = 0
            0x00, 0x00, // arcount = 0
            5, 'a'.code.toByte(), 'p'.code.toByte(), 'p'.code.toByte(), 'l'.code.toByte(), 'e'.code.toByte(),
            3, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(),
            0x00, // root
            0x00, 0x01, // QTYPE = A
            0x00, 0x01, // QCLASS = IN
        )
    }
}
