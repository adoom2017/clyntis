package org.clyntis.android

import org.clyntis.android.data.Localization
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LocalizationTest {
    @Test
    fun resolveFollowsPreferredLanguageOrder() {
        assertEquals("zh", Localization.resolve("zh", listOf("en-US")))
        assertEquals("en", Localization.resolve("en", listOf("zh-Hans-CN")))
        assertEquals("zh", Localization.resolve("system", listOf("zh-Hans-CN", "en-US")))
        assertEquals("en", Localization.resolve("system", listOf("en-US", "zh-Hans-CN")))
        assertEquals("en", Localization.resolve("system", listOf("ja-JP", "fr-FR")))
    }

    @Test
    fun disambiguationContextsAndPlaceholdersWork() {
        Localization.setLanguage("en")
        assertEquals("Connection", Localization.L("连接", context = "tab"))
        assertEquals("Connections", Localization.L("连接"))
        assertEquals("Off", Localization.L("关闭", context = "switch"))
        assertEquals("Close", Localization.L("关闭"))
        assertEquals("Connections (12)", Localization.L("连接（{count}）", mapOf("count" to 12)))

        Localization.setLanguage("zh")
        assertEquals("连接", Localization.L("连接", context = "tab"))
        assertEquals("连接（12）", Localization.L("连接（{count}）", mapOf("count" to 12)))
    }

    @Test
    fun englishTableCoversKeyStrings() {
        assertTrue(Localization.englishText.size >= 250)
    }
}
