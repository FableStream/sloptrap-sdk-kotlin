package org.sloptrap

import java.nio.file.Files

fun main() {
    val officialEmpty =
        "! SlopTrap Public Rule Matched Accounts (v2: account_key<TAB>count)\n" +
        "! Rule: creative-ai-storytelling\n" +
        "! Site: youtube\n" +
        "! Classification: creative_ai\n" +
        "! Tag: creative-content\n" +
        "! Entries: 0\n"
    val officialSig = "dHqTlJASXhxqqs7GdodysbjpgxLqRL545y4snJobkXvw7jl96/tBKbzrbxskYqtHpYoJVmBfQ/xliU7Mt6BmBA=="

    val testPub = "adc14011f82d1c56d956aa4f9d73d8858361a606048525e0d08c638dc75dd8c7"
    val testBody =
        "! SlopTrap Public Rule Matched Accounts (v2: account_key<TAB>count)\n" +
        "! Entries: 2\n" +
        "@spam\t5\tslop\tslop-funnel-spam\n" +
        "@story\t5\tcreative_ai\tcreative-content\n"
    val testSig = "nbaC4bATTu7NmnaTjuDCZT7vaqRi49QwmOukfZ4TAK5Ie8qdPKcT8mP1FzHhrGehOPf7vY3gYww8YDEn3EhkDQ=="

    val path = Files.createTempDirectory("sloptrap-kotlin-test").resolve("exceptions.properties")
    val policy = SlopTrapPolicy(path)

    check(policy.loadVerifiedList("youtube", "creative-ai-storytelling", "2026-11-29T20:36:36Z", officialSig, officialEmpty) == 0)
    check(policy.loadVerifiedList("youtube", "slop-docu-essay-mill", "2026-11-29T21:00:00Z", testSig, testBody, testPub) == 2)
    check(policy.decide("spam").action == "block")
    check(policy.decide("spam").tag == "slop-funnel-spam")
    check(policy.decide("story").classification == "creative_ai")

    val tamperedFailed = runCatching {
        policy.loadVerifiedList("youtube", "slop-docu-essay-mill", "2026-11-29T21:00:00Z", testSig, "$testBody@bad\t9\n", testPub)
    }.isFailure
    check(tamperedFailed)

    policy.loadList("@unknown_tag\t5\tslop\tinvalid-tag-name\n")
    check(policy.decide("@unknown_tag").tag == "slop-general")

    policy.setException("spam", "allow")
    check(SlopTrapPolicy(path).decide("spam").action == "allow")
}
