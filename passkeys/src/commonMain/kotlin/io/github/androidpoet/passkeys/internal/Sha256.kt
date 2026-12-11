package io.github.androidpoet.passkeys.internal

/**
 * SHA-256 (FIPS 180-4), for the few native clients that must hash inputs
 * themselves — the PRF extension's salts on Linux, where libfido2 takes the
 * raw hmac-secret salt. Kotlin's common stdlib has no digest API, and this is
 * small enough not to justify a crypto dependency. Not constant-time; only
 * ever used on public inputs.
 */
internal fun sha256(input: ByteArray): ByteArray {
    val hash = INITIAL_HASH.copyOf()
    val words = IntArray(ROUNDS)
    val padded = pad(input)
    for (block in padded.indices step BLOCK_BYTES) {
        for (t in 0 until WORDS_PER_BLOCK) {
            val offset = block + t * 4
            words[t] =
                (padded[offset].toInt() and 0xFF shl 24) or
                (padded[offset + 1].toInt() and 0xFF shl 16) or
                (padded[offset + 2].toInt() and 0xFF shl 8) or
                (padded[offset + 3].toInt() and 0xFF)
        }
        for (t in WORDS_PER_BLOCK until ROUNDS) {
            val s0 = words[t - 15].rotateRight(7) xor words[t - 15].rotateRight(18) xor (words[t - 15] ushr 3)
            val s1 = words[t - 2].rotateRight(17) xor words[t - 2].rotateRight(19) xor (words[t - 2] ushr 10)
            words[t] = words[t - 16] + s0 + words[t - 7] + s1
        }
        var a = hash[0]
        var b = hash[1]
        var c = hash[2]
        var d = hash[3]
        var e = hash[4]
        var f = hash[5]
        var g = hash[6]
        var h = hash[7]
        for (t in 0 until ROUNDS) {
            val sum1 = e.rotateRight(6) xor e.rotateRight(11) xor e.rotateRight(25)
            val choice = (e and f) xor (e.inv() and g)
            val temp1 = h + sum1 + choice + ROUND_CONSTANTS[t] + words[t]
            val sum0 = a.rotateRight(2) xor a.rotateRight(13) xor a.rotateRight(22)
            val majority = (a and b) xor (a and c) xor (b and c)
            val temp2 = sum0 + majority
            h = g
            g = f
            f = e
            e = d + temp1
            d = c
            c = b
            b = a
            a = temp1 + temp2
        }
        hash[0] += a
        hash[1] += b
        hash[2] += c
        hash[3] += d
        hash[4] += e
        hash[5] += f
        hash[6] += g
        hash[7] += h
    }
    return ByteArray(DIGEST_BYTES) { index -> (hash[index / 4] ushr (24 - (index % 4) * 8)).toByte() }
}

// Message || 0x80 || zero padding || 64-bit big-endian bit length, to a whole number of blocks.
private fun pad(input: ByteArray): ByteArray {
    val bitLength = input.size.toLong() * 8
    val paddedSize = ((input.size + 1 + LENGTH_BYTES + BLOCK_BYTES - 1) / BLOCK_BYTES) * BLOCK_BYTES
    val padded = input.copyOf(paddedSize)
    padded[input.size] = 0x80.toByte()
    for (i in 0 until LENGTH_BYTES) {
        padded[paddedSize - 1 - i] = (bitLength ushr (i * 8)).toByte()
    }
    return padded
}

private const val BLOCK_BYTES = 64
private const val LENGTH_BYTES = 8
private const val WORDS_PER_BLOCK = 16
private const val ROUNDS = 64
private const val DIGEST_BYTES = 32

private val INITIAL_HASH =
    longArrayOf(0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19)
        .map { it.toInt() }
        .toIntArray()

private val ROUND_CONSTANTS =
    longArrayOf(
        0x428a2f98,
        0x71374491,
        0xb5c0fbcf,
        0xe9b5dba5,
        0x3956c25b,
        0x59f111f1,
        0x923f82a4,
        0xab1c5ed5,
        0xd807aa98,
        0x12835b01,
        0x243185be,
        0x550c7dc3,
        0x72be5d74,
        0x80deb1fe,
        0x9bdc06a7,
        0xc19bf174,
        0xe49b69c1,
        0xefbe4786,
        0x0fc19dc6,
        0x240ca1cc,
        0x2de92c6f,
        0x4a7484aa,
        0x5cb0a9dc,
        0x76f988da,
        0x983e5152,
        0xa831c66d,
        0xb00327c8,
        0xbf597fc7,
        0xc6e00bf3,
        0xd5a79147,
        0x06ca6351,
        0x14292967,
        0x27b70a85,
        0x2e1b2138,
        0x4d2c6dfc,
        0x53380d13,
        0x650a7354,
        0x766a0abb,
        0x81c2c92e,
        0x92722c85,
        0xa2bfe8a1,
        0xa81a664b,
        0xc24b8b70,
        0xc76c51a3,
        0xd192e819,
        0xd6990624,
        0xf40e3585,
        0x106aa070,
        0x19a4c116,
        0x1e376c08,
        0x2748774c,
        0x34b0bcb5,
        0x391c0cb3,
        0x4ed8aa4a,
        0x5b9cca4f,
        0x682e6ff3,
        0x748f82ee,
        0x78a5636f,
        0x84c87814,
        0x8cc70208,
        0x90befffa,
        0xa4506ceb,
        0xbef9a3f7,
        0xc67178f2,
    ).map { it.toInt() }.toIntArray()

/** The PRF extension's salt for one input: SHA-256("WebAuthn PRF" || 0x00 || input) (WebAuthn L3 §10.1.4). */
internal fun prfSalt(input: ByteArray): ByteArray = sha256(PRF_CONTEXT + byteArrayOf(0) + input)

private val PRF_CONTEXT = "WebAuthn PRF".encodeToByteArray()
