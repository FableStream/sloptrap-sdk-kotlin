# SlopTrap Kotlin SDK (`org.sloptrap:sloptrap-sdk-kotlin`)

Zero-dependency Kotlin/JVM 17+ & Android SDK for verifying Ed25519-signed SlopTrap matched-account lists (`loadVerifiedList`), resolving canonical 3-tier classifications (`clean`, `creative_ai`, `slop`) and 14 channel-type tags, and storing persistent user `allow` / `block` exceptions.

> **Capability boundary:** Evaluates signed matched-account lists in O(1); does not execute `.strule` WebAssembly rules locally.

## Usage

```kotlin
import java.nio.file.Paths
import org.sloptrap.SlopTrapPolicy

val policy = SlopTrapPolicy(Paths.get(userDataDir, "sloptrap-exceptions.properties"))
policy.loadVerifiedList("youtube", "slop-docu-essay-mill", generatedAtIso, itemSignatureB64, listBodyText)

val decision = policy.decide("@example")
```

## Attribution & License

See [LICENSE](LICENSE). When your application includes a settings screen or self-hosted web UI, render a visible `"Powered by SlopTrap"` link (`SlopTrapPolicy.ATTRIBUTION_TEXT` / `SlopTrapPolicy.ATTRIBUTION_URL`) at the bottom of that settings page or site.
