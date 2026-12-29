package app.acloudroid.suite.securestorage.integration

import android.content.Context
import app.acloudroid.suite.securestorage.SessionRegion

enum class SecureService(val id: String) {
    PHOTOS("photos"), DRIVE("drive"), NOTES("notes"), CALENDAR("calendar"),
    CONTACTS("contacts"), REMINDERS("reminders");

    internal fun owns(packageName: String): Boolean =
        packageName == "app.acloudroid.suite.$id" || packageName == "app.acloudroid.suite.$id.live"
}

/** One store/authority per installed package, with immutable service and selected region. */
class ScopedSecureStorage private constructor(
    val service: SecureService,
    val region: SessionRegion,
    val coordinator: ColdStartSessionCoordinator,
    val nativeCallback: SessionStoreNativeCallback,
    val mediaCache: GenerationScopedMediaCache?,
) : AutoCloseable {
    override fun close() = coordinator.close()

    companion object {
        fun create(context: Context, service: SecureService, region: SessionRegion): IntegrationResult<ScopedSecureStorage> {
            val ctx = context.applicationContext ?: context
            if (!service.owns(ctx.packageName)) return IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT)
            // Same namespace for both region choices so switching region must purge earlier records first.
            val scope = "stage3_${service.id}"
            return try {
                val store = KeystoreSessionAdapter.create(ctx, scope)
                val oracle = SingleBindLivenessOracle()
                val cache = if (service == SecureService.PHOTOS || service == SecureService.DRIVE) {
                    GenerationScopedMediaCache.create(ctx, oracle, scope)
                } else null
                when (val owner = ColdStartSessionCoordinator.createSingleOwner(ctx, store, listOfNotNull(cache), scope)) {
                    is IntegrationResult.Failure -> owner
                    is IntegrationResult.Success -> {
                        val coordinator = owner.value
                        if (cache != null && !oracle.bind(coordinator)) {
                            coordinator.close()
                            IntegrationResult.Failure(IntegrationErrorCode.OWNER_CONFLICT)
                        } else {
                            IntegrationResult.Success(ScopedSecureStorage(service, region, coordinator,
                                RegionBoundStore(region, KeystoreNativeCallbackAdapter(coordinator, store)) {
                                    coordinator.currentSnapshot().state in setOf(LifecycleGateState.READY_FOR_SIGN_IN, LifecycleGateState.ACTIVE_SESSION)
                                }, cache))
                        }
                    }
                }
            } catch (_: Exception) { IntegrationResult.Failure(IntegrationErrorCode.IO_FAILED) }
        }
    }
}

/** Reject region changes at the storage callback ingress before persistence. */
internal class RegionBoundStore(
    private val region: SessionRegion,
    private val delegate: SessionStoreNativeCallback,
    private val canLoad: () -> Boolean = { true },
) : SessionStoreNativeCallback by delegate {
    private inline fun guarded(code: Int, dsid: ByteArray, cookie: ByteArray, client: ByteArray, block: () -> Int): Int {
        try {
            return if (code == region.wireCode.toInt()) block() else NativeCallbackStatus.WRITE_FAILED
        } finally {
            dsid.fill(0); cookie.fill(0); client.fill(0)
        }
    }

    override fun saveAtomicForAttempt(attemptId: Long, regionCode: Int, generation: Long,
        dsid: ByteArray, cookieHeader: ByteArray, clientId: ByteArray): Int =
        guarded(regionCode, dsid, cookieHeader, clientId) {
            delegate.saveAtomicForAttempt(attemptId, regionCode, generation, dsid, cookieHeader, clientId)
        }

    override fun saveAtomicActiveRefresh(regionCode: Int, generation: Long,
        dsid: ByteArray, cookieHeader: ByteArray, clientId: ByteArray): Int =
        guarded(regionCode, dsid, cookieHeader, clientId) {
            delegate.saveAtomicActiveRefresh(regionCode, generation, dsid, cookieHeader, clientId)
        }

    override fun load(): ByteArray {
        val failed = NativeCallbackStatus.LOAD_TAG_READ_FAILED
        if (!canLoad()) return byteArrayOf(failed)
        return try {
            val frame = delegate.load()
            try {
                if (frame.size == 1 && frame[0] == NativeCallbackStatus.LOAD_TAG_NONE && canLoad()) {
                    byteArrayOf(NativeCallbackStatus.LOAD_TAG_NONE)
                } else byteArrayOf(failed)
            } finally { frame.fill(0) }
        } catch (_: Exception) { byteArrayOf(failed) }
    }

    // No legacy path in the new common runtime; initial and refresh must be explicit.
    override fun saveAtomic(regionCode: Int, generation: Long, dsid: ByteArray,
        cookieHeader: ByteArray, clientId: ByteArray): Int =
        guarded(regionCode, dsid, cookieHeader, clientId) { NativeCallbackStatus.WRITE_FAILED }
}
