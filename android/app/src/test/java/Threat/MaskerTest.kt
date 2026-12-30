package threat

import org.junit.Assert.assertEquals
import org.junit.Test
import yuga.app.Masker

/** History masking (brief Phase 6): OTPs and account numbers never reach the History database in clear. */
class MaskerTest {
    @Test fun otpIsFullyMasked() =
        assertEquals("Your OTP is ••••••. Do not share it.", Masker.mask("Your OTP is 482910. Do not share it."))

    @Test fun accountKeepsLastFour() =
        assertEquals("A/c ••••••••1234 debited", Masker.mask("A/c 123456781234 debited"))

    @Test fun spacedCardNumber() =
        assertEquals("Card •••• •••• •••• 5678", Masker.mask("Card 1234 5678 9012 5678"))

    @Test fun shortNumbersKept() =
        assertEquals("Meet at 5 on 12/10, gate 7", Masker.mask("Meet at 5 on 12/10, gate 7"))

    @Test fun phonesAreMaskedHelplinesAndAmountsKept() {
        val t = "Call +91 98765 43210 or 1930. Rs 10000 refund, OTP 4821"
        assertEquals("Call +91 98*** ***10 or 1930. Rs 10000 refund, OTP ••••",
            Masker.mask(t, phones = listOf("+919876543210", "1930"), amounts = listOf("Rs 10000")))
    }

    @Test fun tenDigitMobileAndSenderAreMasked() {
        assertEquals("Call 98******10 now", Masker.mask("Call 9876543210 now"))
        assertEquals("98******10", Masker.sender("9876543210"))
        assertEquals("+91 98******10", Masker.sender("+91 9876543210"))
        assertEquals("VM-HDFCBK", Masker.sender("VM-HDFCBK"))
    }

    @Test fun devanagariDigits() =
        assertEquals("ओटीपी ••••••", Masker.mask("ओटीपी ४८२९१०"))
}
