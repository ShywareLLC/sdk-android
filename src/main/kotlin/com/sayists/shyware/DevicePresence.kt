package com.sayists.shyware

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.location.Geocoder
import android.location.Location
import android.location.LocationManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.CancellationSignal
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.util.Locale
import java.util.concurrent.Executors
import kotlin.coroutines.resume

/**
 * This device's own answer to "where is it, and is it tunnelling?", sent
 * inside an attested request body as `device_presence`. Mirrors the iOS SDK's
 * DevicePresence.swift.
 *
 * The relay knows only the network exit's country, which a VPN moves. The
 * device can see what the network can't, and Play Integrity binds its report
 * to the request:
 *
 * - [vpnActive]: the active network carries a VPN transport. A VPN on a
 *   router is invisible here; the location check covers it.
 * - [inRestrictedRegion]: the device's coarse location falls in one of the
 *   relay's restricted regions (ISO 3166-1 alpha-2).
 *
 * Only these booleans leave the device: never its coordinates or country.
 * In a location-gated deployment the relay decides a ballot's posture from
 * this verdict; it never refuses a vote on the device.
 */
data class DevicePresenceVerdict(
    val vpnActive: Boolean,
    val locationKnown: Boolean,
    val inRestrictedRegion: Boolean,
) {
    fun body(challenge: String): Map<String, Any> = mapOf(
        "challenge" to challenge,
        "vpn_active" to vpnActive,
        "location_known" to locationKnown,
        "in_restricted_region" to inRestrictedRegion,
    )

    companion object {
        /** The verdict for a device in `country` (null: couldn't place itself). */
        fun of(vpnActive: Boolean, country: String?, restrictedRegions: Collection<String>): DevicePresenceVerdict {
            val restricted = restrictedRegions.map { it.uppercase(Locale.ROOT) }.toSet()
            return DevicePresenceVerdict(
                vpnActive = vpnActive,
                locationKnown = country != null,
                inRestrictedRegion = country?.let { it.uppercase(Locale.ROOT) in restricted } ?: false,
            )
        }
    }
}

object DevicePresence {
    /**
     * Assesses this device. Needs ACCESS_COARSE_LOCATION already granted (the
     * app asks); without it, or without a fix within [timeoutMs], location
     * counts as unknown.
     */
    suspend fun assess(context: Context, restrictedRegions: Collection<String>, timeoutMs: Long = 20_000): DevicePresenceVerdict {
        val country = withTimeoutOrNull(timeoutMs) { deviceCountry(context) }
        return DevicePresenceVerdict.of(vpnActive(context), country, restrictedRegions)
    }

    fun vpnActive(context: Context): Boolean {
        val connectivity = context.getSystemService(ConnectivityManager::class.java) ?: return false
        val capabilities = connectivity.getNetworkCapabilities(connectivity.activeNetwork) ?: return false
        return capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
    }

    fun hasLocationPermission(context: Context): Boolean =
        context.checkSelfPermission(Manifest.permission.ACCESS_COARSE_LOCATION) == PackageManager.PERMISSION_GRANTED ||
            context.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED

    private suspend fun deviceCountry(context: Context): String? {
        if (!hasLocationPermission(context) || !Geocoder.isPresent()) return null
        val location = currentLocation(context) ?: return null
        return countryOf(context, location)
    }

    @SuppressLint("MissingPermission")
    private suspend fun currentLocation(context: Context): Location? {
        val manager = context.getSystemService(LocationManager::class.java) ?: return null
        val provider = listOf(LocationManager.NETWORK_PROVIDER, LocationManager.FUSED_PROVIDER, LocationManager.GPS_PROVIDER)
            .firstOrNull { runCatching { manager.isProviderEnabled(it) }.getOrDefault(false) } ?: return null
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            @Suppress("DEPRECATION")
            return manager.getLastKnownLocation(provider)
        }
        return suspendCancellableCoroutine { cont ->
            val cancel = CancellationSignal()
            cont.invokeOnCancellation { cancel.cancel() }
            manager.getCurrentLocation(provider, cancel, Executors.newSingleThreadExecutor()) { cont.resume(it) }
        }
    }

    private suspend fun countryOf(context: Context, location: Location): String? {
        val geocoder = Geocoder(context, Locale.ROOT)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            return suspendCancellableCoroutine { cont ->
                geocoder.getFromLocation(location.latitude, location.longitude, 1, object : Geocoder.GeocodeListener {
                    override fun onGeocode(addresses: MutableList<android.location.Address>) { cont.resume(addresses.firstOrNull()?.countryCode) }
                    override fun onError(errorMessage: String?) { cont.resume(null) }
                })
            }
        }
        return withContext(Dispatchers.IO) {
            @Suppress("DEPRECATION")
            runCatching { geocoder.getFromLocation(location.latitude, location.longitude, 1)?.firstOrNull()?.countryCode }.getOrNull()
        }
    }
}
