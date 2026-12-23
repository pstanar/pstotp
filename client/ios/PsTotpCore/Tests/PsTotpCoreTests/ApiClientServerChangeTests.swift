import Testing
@testable import PsTotpCore

@Suite("ApiClient: tokens belong to the server that issued them")
struct ApiClientServerChangeTests {
    private func signedInClient() async -> ApiClient {
        let client = ApiClient(baseURL: "https://a.example/api", transport: StubTransport([]))
        await client.setTokens(access: "access", refresh: "refresh")
        return client
    }

    @Test func theTokensOfOneServerAreNeverKeptForAnother() async {
        let client = await signedInClient()
        await client.setBaseURL("https://b.example/api")
        #expect(await client.accessToken == nil)
        #expect(await client.refreshToken == nil)
    }

    @Test func settingTheSameServerAgainKeepsTheSession() async {
        let client = await signedInClient()
        await client.setBaseURL("https://a.example/api/")
        #expect(await client.accessToken == "access")
        #expect(await client.refreshToken == "refresh")
    }
}
