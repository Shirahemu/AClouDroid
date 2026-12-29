package app.acloudroid.suite.securestorage.integration

import app.acloudroid.suite.securestorage.AndroidKeystoreSessionStore
import app.acloudroid.suite.securestorage.FaultInjectingFileStorageOps
import app.acloudroid.suite.securestorage.JvmFakeKeystoreAeadProvider
import app.acloudroid.suite.securestorage.SessionRegion
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/**
 * Executes the shared cross-language JSON fixtures (`jni_contract_fixtures_v1.json`) covering:
 * - `load()` wire tags (`0x00` NONE, `0x01` reserved/no-restore, `0x02` READ_FAILED, corrupt/unknown)
 * - `clientId` 1–64 ASCII `[A-Za-z0-9_-]` without truncation/normalization/transformation
 * - `saveAtomic` input zeroization across all exit paths.
 */
class JniContractFixturesTest {
    @get:Rule
    val tempFolder: TemporaryFolder = TemporaryFolder()

    private fun loadFixtureText(): String {
        val stream = javaClass.classLoader?.getResourceAsStream("jni_contract_fixtures_v1.json")
        if (stream != null) {
            return stream.bufferedReader(Charsets.UTF_8).use { it.readText() }
        }
        val candidates = listOf(
            File("src/test/resources/jni_contract_fixtures_v1.json"),
            File("secure-storage/src/test/resources/jni_contract_fixtures_v1.json"),
            File("android-suite/secure-storage/src/test/resources/jni_contract_fixtures_v1.json"),
        )
        val file = candidates.firstOrNull { it.isFile }
        assertNotNull("Expected jni_contract_fixtures_v1.json", file)
        return file!!.readText(Charsets.UTF_8)
    }

    private fun decodeHex(hex: String): ByteArray {
        if (hex.isEmpty()) return ByteArray(0)
        assertEquals(0, hex.length % 2)
        val out = ByteArray(hex.length / 2)
        for (i in out.indices) {
            out[i] = hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
        return out
    }

    @Test
    fun loadFrameFixtureVectorsMatchFailClosedNoRestoreContract() {
        val text = loadFixtureText()
        val pattern = Regex(
            """\{\s*"name":\s*"([^"]+)",\s*"hex":\s*"([^"]*)",\s*"expected":\s*"(NONE|READ_FAILED)"\s*\}""",
        )
        val matches = pattern.findAll(text).toList()
        assertTrue("Expected at least 8 load frame vectors", matches.size >= 8)

        for (m in matches) {
            val name = m.groupValues[1]
            val frame = decodeHex(m.groupValues[2])
            val expected = NativeLoadFrameOutcome.valueOf(m.groupValues[3])
            assertEquals("Fixture vector '$name' failed", expected, NativeLoadFrameValidator.parseNoRestoreFrame(frame))
        }
    }

    @Test
    fun clientIdAndZeroizeFixtureVectorsMatchUnifiedPolicy() {
        val text = loadFixtureText()
        val hexPattern = Regex(
            """\{\s*"name":\s*"([^"]+)",\s*"hex":\s*"([^"]*)",\s*"accepted":\s*(true|false)\s*\}""",
        )
        val asciiPattern = Regex(
            """\{\s*"name":\s*"([^"]+)",\s*"ascii":\s*"([^"]*)",\s*"accepted":\s*(true|false)\s*\}""",
        )
        val vectors = ArrayList<Triple<String, ByteArray, Boolean>>()
        for (m in hexPattern.findAll(text)) {
            vectors.add(Triple(m.groupValues[1], decodeHex(m.groupValues[2]), m.groupValues[3].toBoolean()))
        }
        for (m in asciiPattern.findAll(text)) {
            vectors.add(
                Triple(
                    m.groupValues[1],
                    m.groupValues[2].toByteArray(Charsets.UTF_8),
                    m.groupValues[3].toBoolean(),
                ),
            )
        }
        assertTrue("Expected at least 12 clientId vectors", vectors.size >= 12)

        val root = tempFolder.newFolder()
        val fakeKeystore = JvmFakeKeystoreAeadProvider()
        val store = AndroidKeystoreSessionStore(
            storageDir = File(root, "store"),
            scopeContext = AndroidKeystoreSessionStore.buildScopeContext("fixture-test"),
            cipherProvider = fakeKeystore,
            fileOps = FaultInjectingFileStorageOps(),
            lockFile = File(root, ".store.lock"),
        )
        val adapter = KeystoreSessionAdapter(store)
        val coordinator = ColdStartSessionCoordinator.createSingleOwnerInternal(
            sessionBridge = adapter,
            cacheCleaners = emptyList(),
            stateDir = File(root, "coord"),
            lockFile = File(root, ".coord.lock"),
            storeScope = "fixture-test",
        ).getOrNull()!!

        coordinator.use {
            val callback = KeystoreNativeCallbackAdapter(coordinator, adapter)
            var gen = 1L
            for ((name, rawId, accepted) in vectors) {
                if (coordinator.currentSnapshot().state != LifecycleGateState.READY_FOR_SIGN_IN) {
                    if (coordinator.currentSnapshot().state == LifecycleGateState.ACTIVE_SESSION) {
                        assertEquals(NativeCallbackStatus.OK, callback.markCleanupPending())
                    }
                    assertEquals(NativeCallbackStatus.OK, callback.completeCleanup())
                }
                val attemptId = coordinator.authorizeSignInAttempt().getOrNull()!!

                val dsid = "100001-fixture".toByteArray(Charsets.UTF_8)
                val cookie = "X-APPLE-WEBAUTH-TOKEN=\"SYNTH_FIXTURE\"".toByteArray(Charsets.UTF_8)
                val idBuf = rawId.copyOf()
                val status = callback.saveAtomicForAttempt(
                    attemptId = attemptId,
                    regionCode = SessionRegion.GLOBAL.wireCode.toInt(),
                    generation = gen,
                    dsid = dsid,
                    cookieHeader = cookie,
                    clientId = idBuf,
                )

                // Zeroization MUST hold for EVERY fixture vector (accepted or rejected)!
                assertTrue("dsid not zeroized for $name", dsid.all { it == 0.toByte() })
                assertTrue("cookie not zeroized for $name", cookie.all { it == 0.toByte() })
                assertTrue("clientId not zeroized for $name", idBuf.all { it == 0.toByte() })

                if (accepted) {
                    assertEquals("Expected OK for fixture '$name'", NativeCallbackStatus.OK, status)
                    store.load().getOrNull()!!.use { rec ->
                        assertEquals(
                            "clientId must be stored verbatim for '$name'",
                            String(rawId, Charsets.UTF_8),
                            rec.clientId,
                        )
                    }
                    gen += 1L
                } else {
                    assertEquals("Expected WRITE_FAILED for fixture '$name'", NativeCallbackStatus.WRITE_FAILED, status)
                }
            }
        }
    }
}
