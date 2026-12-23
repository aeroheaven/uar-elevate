package com.uarelevate.app

import android.app.Application
import android.content.Context

/** Process-wide context for the privileged channels, which live outside any
 *  Activity and need a Context to resolve managers and open assets. */
lateinit var appContext: Context
    private set

class UarElevateApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        appContext = applicationContext
    }
}
