package com.caradb.adb

import android.content.Context
import android.util.Base64
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.IOException
import java.io.InputStream
import java.math.BigInteger
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.RSAPrivateCrtKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.RSAPrivateKeySpec
import java.security.spec.RSAPublicKeySpec

/**
 * Генерация, хранение и кодирование ключа RSA для авторизации ADB.
 * Публичный ключ кодируется в фирменный формат Android (структура RSAPublicKey,
 * little-endian: число слов модуля, параметр Монтгомери n0inv, модуль, R^2, экспонента),
 * затем в base64 и отправляется в AUTH RSAPUBLICKEY.
 */
object AdbKey {
    private const val PREFS = "caradb_key"
    private const val P_MOD = "mod"
    private const val P_PRIV = "priv"
    private const val P_PUB = "pub"

    fun load(context: Context): KeyPair {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val m = prefs.getString(P_MOD, null)
        val d = prefs.getString(P_PRIV, null)
        val e = prefs.getString(P_PUB, null)
        if (m != null && d != null && e != null) {
            try {
                val kf = KeyFactory.getInstance("RSA")
                val mod = BigInteger(1, Base64.decode(m, Base64.NO_WRAP))
                val pubExp = BigInteger(1, Base64.decode(e, Base64.NO_WRAP))
                val privExp = BigInteger(1, Base64.decode(d, Base64.NO_WRAP))
                return KeyPair(
                    kf.generatePublic(RSAPublicKeySpec(mod, pubExp)),
                    kf.generatePrivate(RSAPrivateKeySpec(mod, privExp))
                )
            } catch (_: Exception) {
            }
        }
        val kp = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val pub = kp.public as RSAPublicKey
        val priv = kp.private as RSAPrivateCrtKey
        prefs.edit()
            .putString(P_MOD, Base64.encodeToString(pub.modulus.toByteArray(), Base64.NO_WRAP))
            .putString(P_PUB, Base64.encodeToString(pub.publicExponent.toByteArray(), Base64.NO_WRAP))
            .putString(P_PRIV, Base64.encodeToString(priv.privateExponent.toByteArray(), Base64.NO_WRAP))
            .apply()
        return kp
    }

    fun sign(key: KeyPair, token: ByteArray): ByteArray =
        Signature.getInstance("SHA1withRSA").apply {
            initSign(key.private)
            update(token)
        }.sign()

    fun publicKeyString(key: KeyPair): String {
        val pub = key.public as RSAPublicKey
        val n = pub.modulus
        val r32 = BigInteger.ONE.shiftLeft(32)
        val n0inv = r32.subtract(n.mod(r32).modInverse(r32))
        val rr = BigInteger.ONE.shiftLeft(4096).mod(n)
        val buf = ByteBuffer.allocate(524).order(ByteOrder.LITTLE_ENDIAN)
        buf.putInt(64)
        buf.putInt(n0inv.toInt())
        buf.put(toLittleEndian(n, 256))
        buf.put(toLittleEndian(rr, 256))
        buf.putInt(pub.publicExponent.toInt())
        return Base64.encodeToString(buf.array(), Base64.NO_WRAP) + " caradb@caradb"
    }

    private fun toLittleEndian(v: BigInteger, size: Int): ByteArray {
        var be = v.toByteArray()
        if (be[0] == 0.toByte()) be = be.copyOfRange(1, be.size)
        val padded = ByteArray(size)
        System.arraycopy(be, 0, padded, size - be.size, be.size)
        padded.reverse()
        return padded
    }
}

internal class AdbMessage(val cmd: Int, val arg0: Int, val arg1: Int, val payload: ByteArray) {
    companion object {
        const val CNXN = 0x434E584E
        const val AUTH = 0x41555448
        const val OPEN = 0x4F50454E
        const val OKAY = 0x4F4B4159
        const val CLSE = 0x434C5345
        const val WRTE = 0x57525445

        const val A_TOKEN = 1
        const val A_SIGNATURE = 2
        const val A_RSAPUBLICKEY = 3

        fun sum(payload: ByteArray): Int {
            var s = 0
            for (b in payload) s += b.toInt() and 0xFF
            return s
        }
    }

    fun encode(): ByteArray {
        val buf = ByteBuffer.allocate(24 + payload.size).order(ByteOrder.LITTLE_ENDIAN)
        buf.putInt(cmd)
        buf.putInt(arg0)
        buf.putInt(arg1)
        buf.putInt(payload.size)
        buf.putInt(AdbMessage.sum(payload))
        buf.putInt(cmd.inv())
        buf.put(payload)
        return buf.array()
    }
}

class AdbConnection(
    private val host: String,
    private val port: Int,
    private val key: KeyPair
) : Closeable {

    private val socket = Socket()
    private var maxPayload = 4096
    private var nextLocal = 1
    private var activeLocalId = 0
    private var curRemoteId = 0
    private val pending = ArrayDeque<ByteArray>()

    fun connect() {
        socket.connect(InetSocketAddress(host, port), 8000)
        socket.tcpNoDelay = true
        socket.soTimeout = 10000
        writeMessage(AdbMessage(AdbMessage.CNXN, 0x01000001, 262144, ByteArray(0)))
        var m = readMessage()
        var sentSig = false
        var sentKey = false
        while (m.cmd == AdbMessage.AUTH) {
            if (m.arg0 != AdbMessage.A_TOKEN) throw IOException("Неизвестный этап авторизации")
            when {
                !sentSig -> {
                    writeMessage(
                        AdbMessage(AdbMessage.AUTH, AdbMessage.A_SIGNATURE, 0, AdbKey.sign(key, m.payload))
                    )
                    sentSig = true
                }
                !sentKey -> {
                    writeMessage(
                        AdbMessage(
                            AdbMessage.AUTH, AdbMessage.A_RSAPUBLICKEY, 0,
                            (AdbKey.publicKeyString(key) + "\u0000").toByteArray(Charsets.UTF_8)
                        )
                    )
                    sentKey = true
                    // На экране ГУ появится запрос "Разрешить отладку?" - ждём подтверждения
                    socket.soTimeout = 120000
                }
                else -> throw IOException("Разрешение не выдано - подтвердите отладку на экране головного устройства")
            }
            m = readMessage()
        }
        socket.soTimeout = 60000
        if (m.cmd != AdbMessage.CNXN) throw IOException("Соединение не подтверждено")
        if (m.arg1 in 1..1048576) maxPayload = m.arg1
    }

    fun open(service: String): AdbMessage {
        closeStream()
        val localId = nextLocal++
        writeMessage(
            AdbMessage(AdbMessage.OPEN, localId, 0, (service + "\u0000").toByteArray(Charsets.UTF_8))
        )
        val m = readMessage()
        if (m.cmd == AdbMessage.OKAY && m.arg1 == localId) {
            activeLocalId = localId
            curRemoteId = m.arg0
            return AdbMessage(m.cmd, m.arg0, localId, m.payload)
        }
        if (m.cmd == AdbMessage.CLSE) throw IOException("Служба $service недоступна")
        throw IOException("Неожиданный ответ при открытии $service")
    }

    fun read(): ByteArray? {
        if (pending.isNotEmpty()) return pending.removeFirst()
        while (true) {
            val m = readMessage()
            when (m.cmd) {
                AdbMessage.WRTE -> {
                    writeMessage(AdbMessage(AdbMessage.OKAY, activeLocalId, m.arg0))
                    if (m.payload.isNotEmpty()) {
                        pending.add(m.payload)
                        return pending.removeFirst()
                    }
                }
                AdbMessage.CLSE -> {
                    activeLocalId = 0
                    return null
                }
                AdbMessage.OKAY -> continue
                else -> throw IOException("Неожиданное сообщение во время чтения")
            }
        }
    }

    fun send(data: ByteArray) {
        require(activeLocalId != 0) { "Нет активного потока" }
        var off = 0
        while (off < data.size) {
            val end = minOf(off + maxPayload, data.size)
            writeMessage(
                AdbMessage(AdbMessage.WRTE, activeLocalId, curRemoteId, data.copyOfRange(off, end))
            )
            while (true) {
                val m = readMessage()
                when (m.cmd) {
                    AdbMessage.OKAY -> break
                    AdbMessage.WRTE -> {
                        if (m.payload.isNotEmpty()) pending.add(m.payload)
                        writeMessage(AdbMessage(AdbMessage.OKAY, activeLocalId, m.arg0))
                    }
                    AdbMessage.CLSE -> throw IOException("Поток закрыт во время передачи")
                    else -> throw IOException("Неожиданное сообщение при передаче")
                }
            }
            off = end
        }
    }

    fun runCommand(command: String): String {
        open("shell:" + command)
        val out = ByteArrayOutputStream()
        while (true) {
            val chunk = read() ?: break
            out.write(chunk)
        }
        return String(out.toByteArray(), Charsets.UTF_8).replace("\r", "")
    }

    fun push(path: String, input: InputStream) {
        val s = open("sync:")
        try {
            val fileinfo = (path + ",420").toByteArray(Charsets.UTF_8)
            val head = ByteArrayOutputStream()
            head.write("SEND".toByteArray(Charsets.US_ASCII))
            head.write(le32(fileinfo.size))
            head.write(fileinfo)
            send(head.toByteArray())

            val buf = ByteArray(8192)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                if (n == 0) continue
                val pkt = ByteArrayOutputStream()
                pkt.write("DATA".toByteArray(Charsets.US_ASCII))
                pkt.write(le32(n))
                pkt.write(buf, 0, n)
                send(pkt.toByteArray())
            }
            val donePkt = ByteArrayOutputStream()
            donePkt.write("DONE".toByteArray(Charsets.US_ASCII))
            donePkt.write(le32((System.currentTimeMillis() / 1000).toInt()))
            send(donePkt.toByteArray())

            val resp = receiveSync()
            val headStr = if (resp.size >= 4) String(resp, 0, 4, Charsets.US_ASCII) else ""
            if (headStr != "OKAY") {
                throw IOException(if (headStr == "FAIL") failMessage(resp) else "sync: неожиданный ответ")
            }
            try {
                val quit = ByteArrayOutputStream()
                quit.write("QUIT".toByteArray(Charsets.US_ASCII))
                quit.write(le32(0))
                send(quit.toByteArray())
            } catch (_: Exception) {
            }
        } finally {
            closeStream()
        }
    }

    private fun receiveSync(): ByteArray {
        val acc = ByteArrayOutputStream()
        while (true) {
            val chunk = read() ?: break
            acc.write(chunk)
            if (isCompleteSync(acc.toByteArray())) break
        }
        return acc.toByteArray()
    }

    private fun isCompleteSync(b: ByteArray): Boolean {
        if (b.size < 4) return false
        val cmd = String(b, 0, 4, Charsets.US_ASCII)
        return when (cmd) {
            "OKAY" -> true
            "FAIL" -> b.size >= 8 && b.size >= 8 + leIntAt(b, 4)
            else -> true
        }
    }

    private fun failMessage(resp: ByteArray): String {
        if (resp.size < 8) return "sync: FAIL"
        val len = leIntAt(resp, 4)
        if (len <= 0 || 8 + len > resp.size) return "sync: FAIL"
        return String(resp, 8, len, Charsets.UTF_8)
    }

    private fun le32(v: Int): ByteArray = byteArrayOf(
        (v and 0xFF).toByte(),
        (v shr 8 and 0xFF).toByte(),
        (v shr 16 and 0xFF).toByte(),
        (v shr 24 and 0xFF).toByte()
    )

    private fun leIntAt(b: ByteArray, off: Int): Int {
        if (off + 4 > b.size) return 0
        return (b[off].toInt() and 0xFF) or
            ((b[off + 1].toInt() and 0xFF) shl 8) or
            ((b[off + 2].toInt() and 0xFF) shl 16) or
            ((b[off + 3].toInt() and 0xFF) shl 24)
    }

    private fun writeMessage(msg: AdbMessage) {
        val out = socket.getOutputStream()
        out.write(msg.encode())
        out.flush()
    }

    private fun readFully(buf: ByteArray) {
        var off = 0
        val ins = socket.getInputStream()
        while (off < buf.size) {
            val n = ins.read(buf, off, buf.size - off)
            if (n <= 0) throw IOException("Соединение разорвано")
            off += n
        }
    }

    private fun readMessage(): AdbMessage {
        val header = ByteArray(24)
        readFully(header)
        val b = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN)
        val cmd = b.int
        val arg0 = b.int
        val arg1 = b.int
        val len = b.int
        val sum = b.int
        val magic = b.int
        if (magic != cmd.inv()) throw IOException("Повреждённый кадр ADB")
        if (len < 0 || len > (1 shl 20)) throw IOException("Слишком большой кадр ADB")
        val payload = if (len > 0) ByteArray(len).also { readFully(it) } else ByteArray(0)
        if (payload.isNotEmpty()) {
            val s = AdbMessage.sum(payload)
            if (s != sum) throw IOException("Неверная контрольная сумма")
        }
        return AdbMessage(cmd, arg0, arg1, payload)
    }

    fun closeStream() {
        if (activeLocalId != 0) {
            try {
                writeMessage(AdbMessage(AdbMessage.CLSE, activeLocalId, curRemoteId, ByteArray(0)))
            } catch (_: Exception) {
            }
            activeLocalId = 0
        }
    }

    override fun close() {
        try {
            closeStream()
        } catch (_: Exception) {
        }
        try {
            socket.close()
        } catch (_: Exception) {
        }
    }
}
