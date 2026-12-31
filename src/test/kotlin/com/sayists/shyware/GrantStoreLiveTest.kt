package com.sayists.shyware

import kotlinx.coroutines.runBlocking
import okhttp3.OkHttpClient
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File

/** Live seller leg against Thumbprint (node/solicitationGrants.cjs): skipped unless SOL_PHONE_STATE and SOL_DEVICE name files. */
class GrantStoreLiveTest {
    @Test
    fun sellerSealsAndGrantsOnThumbprint() = runBlocking {
        val statePath = System.getenv("SOL_PHONE_STATE"); val devicePath = System.getenv("SOL_DEVICE")
        assumeTrue(statePath != null && devicePath != null)
        val st = JSONObject(File(statePath!!).readText()); val d = JSONObject(File(devicePath!!).readText())
        val device = DiditDevice(d.getString("userId"), d.getString("deviceId"), d.getString("secretHex"), d.getString("identityKeyHex"))
        val token = st.getString("token"); val run = st.getString("run"); val campaign = st.getString("campaignAddress")
        val http = OkHttpClient(); val gate = "https://attest.thumbprint.us:8443"; val scope = "thumbprint/store/solicitations/seal"
        val ra = "https://vote.thumbprint.us/api/solicitations/wire-half"
        val sealed = EnclaveTransport.sealing(http, gate)
        val key = SplitKey.keyFor(sealed, http, gate, ra, "thumbprint", "thumbprint", scope, SplitKey.diditProof(device, scope))
        assertArrayEquals(key, SplitKey.keyFor(sealed, http, gate, ra, "thumbprint", "thumbprint", scope, SplitKey.diditProof(device, scope)))
        val store = GrantStore("https://vote.thumbprint.us/api/solicitations", "thumbprint/solicitations", http) { mapOf("Authorization" to "Bearer $token") }
        store.publish(key, JSONObject().put("v", 1).put("email", "android-seller-$run@example.invalid").put("phone", "+15555550123"))
        assertEquals(1, store.grantAll(key, "solicitation").count { it.optString("address") == campaign })
        val fresh = GrantStore("https://vote.thumbprint.us/api/solicitations", "thumbprint/solicitations", http) { mapOf("Authorization" to "Bearer $token") }
        assertEquals("+15555550123", fresh.item(key)?.entry?.getString("phone"))
    }
}
