package com.uarelevate.app.priv

/** Resolves the channel the user picked. `AUTO` never overrides an explicit choice. */
object Channels {
    private val stellar = StellarChannel
    private val shizuku = ShizukuChannel

    fun all(): List<PrivChannel> = listOf(stellar, shizuku)

    fun explicit(kind: ChannelKind): PrivChannel? = when (kind) {
        ChannelKind.STELLAR -> stellar
        ChannelKind.SHIZUKU -> shizuku
        ChannelKind.AUTO -> null
    }

    fun state(kind: ChannelKind): PrivState {
        explicit(kind)?.let { return it.state() }
        all().forEach { channel ->
            val state = channel.state()
            if (state.binder) return state
        }
        return PrivState(detail = "no channel service running")
    }

    fun active(kind: ChannelKind): PrivChannel? {
        explicit(kind)?.let { return it }
        return all().firstOrNull { it.state().binder }
    }
}
