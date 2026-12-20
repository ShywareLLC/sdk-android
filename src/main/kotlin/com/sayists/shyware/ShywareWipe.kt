package com.sayists.shyware

import android.content.Context
import android.webkit.CookieManager

/**
 * Erases what ties this device to a person's participation, with no UI and
 * no opinions. The app decides when (a panic button, a duress code, a
 * sign-out) and calls [erase]. Same shape as the web SDK's `erase()` and
 * iOS's `ShywareWipe.erase`.
 *
 * Order: the app's `before` steps (e.g. revoke a credential while the device
 * keys still exist), then what the SDK keeps on this device plus the
 * preference files the app names, then the app's `after` steps (its auth
 * sign-out, its own stores). Every step is best-effort: a failure is
 * reported and never stops the rest.
 *
 * What the SDK erases: its ballot receipts (`shyware_receipts_<appId>`), its
 * secret store ([EncryptedSecretStore], `shyware_secrets_<appId>`), the
 * SharedPreferences files named in `preferences` (encrypted or not), the
 * app's cache directory and WebView cookies.
 */
object ShywareWipe {

    class Step(val name: String, val run: suspend () -> Unit)

    data class Outcome(val step: String, val error: String?) {
        val ok: Boolean get() = error == null
    }

    data class Report(val steps: List<Outcome>) {
        val ok: Boolean get() = steps.all { it.ok }
        fun outcome(name: String): Outcome? = steps.firstOrNull { it.step == name }
    }

    suspend fun erase(
        context: Context,
        appId: String,
        preferences: List<String> = emptyList(),
        before: List<Step> = emptyList(),
        after: List<Step> = emptyList(),
    ): Report = runSteps(before + sdkSteps(context.applicationContext, appId, preferences) + after)

    /** Runs steps in order, best-effort. Public for tests and for apps composing their own list. */
    suspend fun runSteps(steps: List<Step>): Report {
        val outcomes = steps.map { step ->
            try {
                step.run()
                Outcome(step.name, null)
            } catch (e: Throwable) {
                if (e is kotlinx.coroutines.CancellationException) throw e
                Outcome(step.name, e.message ?: e::class.java.simpleName)
            }
        }
        return Report(outcomes)
    }

    private fun sdkSteps(context: Context, appId: String, preferences: List<String>): List<Step> = listOf(
        Step("receipts") { deletePreferences(context, "shyware_receipts_$appId") },
        Step("secrets") { deletePreferences(context, EncryptedSecretStore.defaultFileName(appId)) },
        Step("preferences") { preferences.forEach { deletePreferences(context, it) } },
        Step("cache") { context.cacheDir.listFiles()?.forEach { it.deleteRecursively() } },
        Step("cookies") {
            CookieManager.getInstance().apply { removeAllCookies(null); flush() }
        },
    )

    private fun deletePreferences(context: Context, name: String) {
        context.getSharedPreferences(name, Context.MODE_PRIVATE).edit().clear().commit()
        context.deleteSharedPreferences(name)
    }
}
