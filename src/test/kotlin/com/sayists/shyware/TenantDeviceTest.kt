package com.sayists.shyware

import kotlinx.coroutines.test.runTest
import okhttp3.Interceptor
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import okio.Buffer
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class TenantDeviceTest {
    private data class Sent(val path: String, val auth: String?, val attest: String?, val bytes: ByteArray)

    /** A fake consumer: /api/members/registry lists `leaves`; the ledger takes writes; web sessions answer. */
    private fun server(sent: MutableList<Sent>, leaves: () -> List<String>) = OkHttpClient.Builder().addInterceptor(Interceptor { chain ->
        val req = chain.request()
        val bytes = req.body?.let { b -> Buffer().also { b.writeTo(it) }.readByteArray() } ?: ByteArray(0)
        val path = req.url.encodedPath
        sent += Sent(path, req.header("Authorization"), req.header("X-Attest-Token"), bytes)
        val (code, text) = when {
            path.endsWith("/members/registry") -> 200 to JSONObject().put("leaves", JSONArray(leaves())).toString()
            path.endsWith("/dispatch") -> 200 to """{"status":200,"body":{"ok":true}}"""
            path.endsWith("/web-sessions/pending") -> 200 to """{"sessions":[{"session_id":"s1","created_at":1,"expires_at":301,"commitment":"ab12cd34ef"}]}"""
            path.endsWith("/presence") -> 200 to """{"location_assessed":true,"presence_challenge":"ch1","restricted_regions":[]}"""
            path.endsWith("/web-sessions/approve") -> 200 to """{"state":"approved","write_only":false,"allowed_actions":["register"]}"""
            else -> 404 to "{}"
        }
        Response.Builder().request(req).protocol(Protocol.HTTP_1_1).code(code).message("x")
            .body(text.toResponseBody("application/json".toMediaType())).build()
    }).build()

    private fun device(http: OkHttpClient, store: SecretStore = MemorySecretStore(), attestation: (suspend (ByteArray) -> String)? = { "tok-${it.size}" }) =
        TenantDevice("keybox", "https://x.example/", "https://gate.example", store, { "id" }, attestation, http = http)

    @Test fun aRegisteredPhoneRegistersOnceAndItsWritesCarryItsAttestation() = runTest {
        val sent = mutableListOf<Sent>()
        lateinit var d: TenantDevice
        val http = server(sent) { listOf(d.leaf()) }
        d = device(http)
        val s = TwoListSubmitter("https://x.example/api/ledger", "store", http, device = d)
        s.submit(JSONObject().put("op", "submit"))
        s.submit(JSONObject().put("op", "submit"))
        val paths = sent.map { it.path }
        assertEquals("registration is checked once, before the first write", 1, paths.count { it == "/api/members/registry" })
        assertEquals(2, paths.count { it == "/api/ledger/dispatch" })
        assertTrue(paths.indexOf("/api/members/registry") < paths.indexOf("/api/ledger/dispatch"))
        assertTrue(sent.filter { it.path.endsWith("/dispatch") }.all { it.attest?.startsWith("tok-") == true })
    }

    @Test fun anUnattestedPhoneWritesNothing() = runTest {
        val sent = mutableListOf<Sent>()
        val http = server(sent) { emptyList() }
        val s = TwoListSubmitter("https://x.example/api/ledger", "chat", http, device = device(http, attestation = null))
        try { s.submit(JSONObject().put("op", "submit")); fail("an unattested phone wrote") } catch (e: TenantDevice.Failure) {
            assertTrue(e.message!!.contains("Play Integrity"))
        }
        assertTrue(sent.none { it.path.endsWith("/dispatch") })
    }

    @Test fun aPublishedLeafThatLeftTheRegistryIsSuspendedNotReRegistered() = runTest {
        val sent = mutableListOf<Sent>()
        val store = MemorySecretStore()
        val http = server(sent) { emptyList() }
        val d = device(http, store)
        store.put("keybox-device-published:${d.leaf()}", "1")
        try { d.register(); fail("a suspended phone registered again") } catch (e: TenantDevice.Failure) {
            assertTrue(e.message!!.contains("suspended"))
        }
        assertEquals(listOf("/api/members/registry"), sent.map { it.path })
    }

    @Test fun approvingABrowserNamesItsLeafBehindTheSignIn() = runTest {
        val sent = mutableListOf<Sent>()
        val d = device(server(sent) { emptyList() })
        val pending = d.pendingBrowsers()
        assertEquals("ab12 cd34", pending.single().commitmentLabel)
        d.approveBrowser(pending[0], "42") { DevicePresenceVerdict(vpnActive = false, locationKnown = true, inRestrictedRegion = false) }
        val approve = sent.last { it.path == "/api/members/web-sessions/approve" }
        assertEquals("Bearer id", approve.auth)
        val body = JSONObject(String(approve.bytes, Charsets.UTF_8))
        assertEquals("ab12cd34ef", body.getString("commitment"))
        assertEquals("42", body.getString("code"))
    }
}
