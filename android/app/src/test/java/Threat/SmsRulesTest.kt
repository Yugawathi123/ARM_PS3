package threat

import org.junit.Assert.assertEquals
import org.junit.Test
import threat.v2.llm.ExplainV2
import yuga.app.sms.FlagPolicy
import yuga.app.sms.SmsParts

/** The pure parts of the automatic SMS check. The rest needs Android and is in SmsTest (on the phone). */
class SmsRulesTest {
    @Test fun multiPartMessagesAreJoinedPerSender() = assertEquals(
        mapOf("A" to "Update your KYC at http://x.top", "B" to "hello"),
        SmsParts.join(listOf("A" to "Update your KYC at ", "B" to "hello", "A" to "http://x.top")))

    @Test fun aDomainIsWrittenSoItCannotBeTapped() = assertEquals("sbi-kyc[.]top", FlagPolicy.defang("sbi-kyc.top"))

    @Test fun phoneNumbersAndCodesNeverReachLlama() {
        assertEquals("call [NUMBER] now", ExplainV2.redact("call 9876543210 now"))
        assertEquals("call [NUMBER]", ExplainV2.redact("call +91 98765 43210"))
        assertEquals("your OTP is [OTP]".replace("is ", ""), ExplainV2.redact("your OTP 482910"))
        assertEquals("about every 301 seconds, 192.168.100.200", ExplainV2.redact("about every 301 seconds, 192.168.100.200"))
    }
}
