package io.github.androidpoet.passkeys.internal

import kotlin.test.Test
import kotlin.test.assertEquals

class Sha256Test {
    private fun ByteArray.hex(): String = joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }

    @Test
    fun test_sha256_emptyInput_matchesFipsVector() {
        assertEquals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", sha256(ByteArray(0)).hex())
    }

    @Test
    fun test_sha256_abc_matchesFipsVector() {
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", sha256("abc".encodeToByteArray()).hex())
    }

    @Test
    fun test_sha256_twoBlockMessage_matchesFipsVector() {
        val input = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".encodeToByteArray()

        assertEquals("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1", sha256(input).hex())
    }

    @Test
    fun test_sha256_lengthAtPaddingBoundary_matchesKnownDigest() {
        // 55 bytes is the longest message whose padding fits one block; 56 needs two.
        assertEquals("9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318", sha256(ByteArray(55) { 'a'.code.toByte() }).hex())
        assertEquals("b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a", sha256(ByteArray(56) { 'a'.code.toByte() }).hex())
    }

    @Test
    fun test_prfSalt_hashesContextSeparatorAndInput() {
        val input = byteArrayOf(1, 2, 3)

        val salt = prfSalt(input)

        assertEquals(sha256("WebAuthn PRF".encodeToByteArray() + byteArrayOf(0, 1, 2, 3)).hex(), salt.hex())
        assertEquals(32, salt.size)
    }
}
