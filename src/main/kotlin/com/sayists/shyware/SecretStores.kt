package com.sayists.shyware

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey

/**
 * The [SecretStore] for apps: AES-256-GCM EncryptedSharedPreferences under a
 * key in the Android Keystore (hardware-backed where the device has it).
 * Holds the enclave device credential, per-poll voter keys and anything else
 * the SDK or the app keeps secret.
 *
 * The default file is `shyware_secrets_<appId>`, which [ShywareWipe.erase]
 * removes without being told. An app that keeps an older file name passes it
 * as [fileName] and names it in `erase(preferences = ...)`.
 */
class EncryptedSecretStore(
    context: Context,
    appId: String,
    val fileName: String = defaultFileName(appId),
) : SecretStore {
    private val prefs: SharedPreferences = EncryptedSharedPreferences.create(
        context.applicationContext,
        fileName,
        MasterKey.Builder(context.applicationContext).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build(),
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
    )

    override fun get(key: String): String? = prefs.getString(key, null)
    override fun put(key: String, value: String) { prefs.edit().putString(key, value).commit() }
    override fun remove(key: String) { prefs.edit().remove(key).commit() }
    override fun keys(): Set<String> = prefs.all.keys

    companion object {
        fun defaultFileName(appId: String) = "shyware_secrets_$appId"
    }
}
