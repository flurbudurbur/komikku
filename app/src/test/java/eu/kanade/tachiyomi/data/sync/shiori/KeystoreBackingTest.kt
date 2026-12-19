package eu.kanade.tachiyomi.data.sync.shiori

import io.kotest.matchers.shouldBe
import org.junit.jupiter.api.Test

class KeystoreBackingTest {

    @Test
    fun `tee and strongbox security levels are hardware backed`() {
        KeystoreBacking.fromSecurityLevel(1) shouldBe KeystoreBacking.HARDWARE
        KeystoreBacking.fromSecurityLevel(2) shouldBe KeystoreBacking.HARDWARE
    }

    @Test
    fun `software security level is not hardware backed`() {
        KeystoreBacking.fromSecurityLevel(0) shouldBe KeystoreBacking.SOFTWARE
    }

    @Test
    fun `unknown security level stays unknown`() {
        KeystoreBacking.fromSecurityLevel(-1) shouldBe KeystoreBacking.UNKNOWN
        KeystoreBacking.fromSecurityLevel(99) shouldBe KeystoreBacking.UNKNOWN
    }

    @Test
    fun `inside secure hardware flag maps to hardware or software`() {
        KeystoreBacking.fromInsideSecureHardware(true) shouldBe KeystoreBacking.HARDWARE
        KeystoreBacking.fromInsideSecureHardware(false) shouldBe KeystoreBacking.SOFTWARE
    }
}
