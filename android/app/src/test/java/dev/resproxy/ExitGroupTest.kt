package dev.resproxy

import dev.resproxy.net.ExitGroup
import dev.resproxy.net.TailnetExitNode
import org.junit.Assert.assertEquals
import org.junit.Test

/** Mullvad's exit nodes grouped like Tailscale's app (and iOS's ExitGroup). */
class ExitGroupTest {
    private fun n(id: String, country: String, cc: String, city: String, prio: Int, online: Boolean = true) =
        TailnetExitNode(id = id, name = id, online = online, mullvad = true, country = country, countryCode = cc, city = city, priority = prio)

    @Test fun groupsCountriesAndCities() {
        val nodes = listOf(n("se1", "Sweden", "SE", "Gothenburg", 10), n("se2", "Sweden", "SE", "Stockholm", 50),
            n("se3", "Sweden", "SE", "Stockholm", 90, online = false), n("de1", "Germany", "DE", "Berlin", 5),
            TailnetExitNode(id = "nas", name = "nas"))
        val countries = ExitGroup.countries(nodes)
        assertEquals(listOf("Germany", "Sweden"), countries.map { it.name })
        assertEquals("se2", countries[1].best?.id) // online first, then priority
        val cities = ExitGroup.cities(countries[1].nodes)
        assertEquals(listOf("Gothenburg", "Stockholm"), cities.map { it.name })
        assertEquals(listOf("se2", "se3"), cities[1].nodes.map { it.id })
        assertEquals("🇸🇪", ExitGroup.flag("se"))
        assertEquals("", ExitGroup.flag(""))
    }
}
