package io.github.androidpoet.passkeys.testing

import io.github.androidpoet.passkeys.PasskeyException
import io.github.androidpoet.passkeys.PasskeyResult
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

class FakePasskeySignalsTest {
    @Test
    fun test_signals_areRecordedInOrder() =
        runTest {
            val signals = FakePasskeySignals()

            signals.unknownCredential("example.org", "Y3JlZA")
            signals.allAcceptedCredentials("example.org", "dXNlcg", listOf("YQ", "Yg"))
            signals.currentUserDetails("example.org", "dXNlcg", "ada", "Ada")

            assertEquals(
                listOf(
                    FakePasskeySignals.Signal.UnknownCredential("example.org", "Y3JlZA"),
                    FakePasskeySignals.Signal.AllAcceptedCredentials("example.org", "dXNlcg", listOf("YQ", "Yg")),
                    FakePasskeySignals.Signal.CurrentUserDetails("example.org", "dXNlcg", "ada", "Ada"),
                ),
                signals.signals,
            )
        }

    @Test
    fun test_result_scriptedFailure_isReturned() =
        runTest {
            val signals = FakePasskeySignals()
            signals.result = PasskeyResult.Failure(PasskeyException.Unsupported())

            val result = signals.unknownCredential("example.org", "Y3JlZA")

            assertIs<PasskeyException.Unsupported>(assertIs<PasskeyResult.Failure>(result).error)
        }

    @Test
    fun test_reset_clearsSignalsAndResult() =
        runTest {
            val signals = FakePasskeySignals()
            signals.result = PasskeyResult.Failure(PasskeyException.Unsupported())
            signals.unknownCredential("example.org", "Y3JlZA")

            signals.reset()

            assertTrue(signals.signals.isEmpty())
            assertIs<PasskeyResult.Success<Unit>>(signals.unknownCredential("example.org", "Y3JlZA"))
        }
}
