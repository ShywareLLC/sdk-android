package com.sayists.shyware

import okhttp3.OkHttpClient

/**
 * The one way the SDK reaches an IDV enclave: every call sealed with Oblivious
 * HTTP ([ObliviousHttpInterceptor]) to the enclave's own gateway (`<base>/ohttp`),
 * so the edge relays ciphertext only. [EnclaveClient] (Thumbprint's voter),
 * [TenantEnrollmentClient] and every program built on it use this.
 *
 * Pins: the caller's (a shyconfig's identity.attestation_service_ohttp_key_configs_hex),
 * or, for the shared enclave at [SHARED_HOST], the pins below (the same list every
 * consumer shyconfig carries). Another host with no pins is reached as it is
 * (a self-hosted enclave without a gateway, tests).
 */
object EnclaveTransport {
    const val SHARED_HOST = "attest.thumbprint.us"

    /** The shared enclave's key configurations, most preferred first (X-Wing, then X25519). */
    val SHARED_OHTTP_KEY_CONFIGS_HEX: List<String> = listOf(
        "02647a845c29273b2f0f15c93fc052f63278989075c23664da696f9e559e1d82233645c99ab31ac2c331473b2b6d3b9f38d4412ec69586b203bfe76b0ad899c5c31bc548a42e544ba017b30514a1138b9732295f1d8a06cb23a8c298a9d0357bd9d3bb244362d7f86b2dc48ab7e181eca68174cca0dcf62d04a15c000978697cc85b86989ed8bc95e9560774b60d225112ba611a474106d772b8d3a01873377ea6c4c4641b24668988b6ab752359bac4b70ed44488021db81b09073baa4e9246df417af9d3b958f4a8dee3b98df6354f78ad7d9393eeb1bf2ad29f5003c369d0427e2bceda37c13f47c794981a19e786179b81f88cc8b5bb9c12f936164046e7489d37eab400946e823b1d5ee583f8f198cac8cbc9bc6233700aaa1292db0baf5a244bf2f715ce64635a50784bc14c8333c9d299508e9c41f16952f2330f668c0535e13e7804596fe10458e32ab59b2809e72ae0e572e5101ded090bf975a9e9b5b72be03095086f34490b18393235a7890ee0a60f80aaade5c0fd1bc851798445536e892393497a27a61a6a9f37a8e8f1000e91589eb978039bc2aed1760d998952524594940857056484a7b36fc41769a87f939b56f46a921e7c49e246b7d08c862528af1bc1266d185923cc7d10c60c9b4a9643594c50db5a167483ee8495b4085fea18975cec17ce01871b8906b2358bf9662e873a5c03d66d175917bebcce33431a05205670167ab171b8f6231b1fdb9d9ee245cc2799d9865d0b848d9ff19158713f86a5829aa774dfe2c048313b343cb917099d3e214778e7ba2f994fc2d59e43f0bb2cd28f8fc2032846155f3b31e2473bbcaa1ae05440ce87aaf890c8e8e0b1c9d700181a80de750806452bec4a9abbd76116cbabdbf4264b85cd3f334eba608c167352b55c787ea8aa7804619a9564abb5a1b36a594c0951a43c6147b0621c107cd7d46c687aa1aab2a74d980893720e2ef26aab5866c3e54348fca28bba8cefe65dca77970e3aa602d7938c42c7fc70987f6c6acd6a13c98301f84078f1c256975cb83dfa8c7e01101271b499b4a4b1b91d79abcc438555d3854e5241570fd498c825b492932ec89482e9325c5180a6f4362e65265c190174f844872c987a034668bdd46f38ab2a41bb06d2257fcf06830989789acb8b2f4211100987a57650c1f816071baae7259ea5a3bdfc7372ae53c9b8ab03891728aa3ccb65733ae4f8c10d86146a931a4d50adf232b39c4320ddfc068a426dd809545f4b2d432b7e4eb3bfa35049086c7efd30026bfbbc0342b4d5ab32f4d3668b968f0c90375f94651d64a54878290099cf5cb69fc462af851c15f3863464583bf32aa0a1ecbadc88b6827bc2bb7b28bedb373d391fdea0856a0c343b1387037603a722118a661c1c641d9fe88a292268351cadd7d71b3eaa5ce06b99a0ac4e24578a1583b4f743a7ea47573758382bd3b52861cbc4ea4096fa68222a53905115286269117015b4895fcb3709f9c50b76f111712835e5dc5a996c68c51ac2728ca5c7f45dd6a6b0f5e8b01b9105144006f08c9c5d389a2094c9a4b14b07c0917763ce69aa64e1806b0e33bfa7e933c32094b4a3193627164b29827ad572cd6c4e6a022a0b45b15f62dc45cad0f16ecb162384b05200d906c8e61e1b01d792c2cbca18cb51ebfd05d6ece1b55ba0b6cf6ac0332b8efe34e31006fe6786a74738bf636d25044211000400010002",
        "010020b536490881a857c7ddc4c1bf41638a9915e11b6c3ac70860b765211f36a0d119000400010001",
    )

    private fun host(base: String) = base.substringAfter("://").substringBefore('/').substringBefore(':')

    /** The pins for [gateBase]: [configsHex] when given and non-empty, the shared pins on [SHARED_HOST], else none. */
    fun pins(gateBase: String, configsHex: List<String>? = null): List<String>? =
        configsHex?.takeIf { it.isNotEmpty() } ?: SHARED_OHTTP_KEY_CONFIGS_HEX.takeIf { host(gateBase) == SHARED_HOST }

    /**
     * [http] with [gateBase]'s calls sealed. A pin this code can't use throws
     * ([ObliviousHttp.BadKeyConfig]): never a plain fallback.
     */
    fun sealing(http: OkHttpClient, gateBase: String, configsHex: List<String>? = null): OkHttpClient {
        val pins = pins(gateBase, configsHex) ?: return http
        val configs = pins.map { it.hexToBytes() ?: throw ObliviousHttp.BadKeyConfig() }
        val seal = ObliviousHttpInterceptor(setOf(host(gateBase)), configs, gateBase.trimEnd('/') + "/ohttp")
        // First, so the app's own interceptors (logging, its server's sealing) only ever see the sealed request.
        return http.newBuilder().apply { interceptors().add(0, seal) }.build()
    }
}
