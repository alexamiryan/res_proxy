package dev.resproxy

import dev.resproxy.data.Account
import dev.resproxy.data.Provider
import dev.resproxy.provider.CatalogSource
import dev.resproxy.provider.ProviderLocations
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class LocationCacheTest {
    @get:Rule val dir = TemporaryFolder()
    private val account = Account(Provider.GEONODE, username = "geonode_abc", password = "pw")

    private fun cached(at: Long = System.currentTimeMillis()) = dir.newFile().apply {
        writeText("$at\n[{\"code\":\"bg\",\"name\":\"Bulgaria\"}]")
    }

    /** The process start creates one per provider: that must not read megabytes of JSON. */
    @Test fun creatingItReadsNothing() {
        val l = ProviderLocations(Provider.GEONODE, cached())
        assertTrue(l.catalog.value.countries.isEmpty())
        assertTrue(l.catalog.value.loading)
    }

    @Test fun loadReadsTheCacheOnce() = runBlocking {
        val f = cached()
        val l = ProviderLocations(Provider.GEONODE, f)
        l.load()
        assertEquals(CatalogSource.CACHED, l.catalog.value.source)
        assertEquals(listOf("bg"), l.catalog.value.countries.map { it.code })
        val first = l.catalog.value
        f.delete()
        l.load()
        assertTrue(first === l.catalog.value)
    }

    /** Home asks before the accounts are read: the cache is still used afterwards, without a new download. */
    @Test fun aMissingAccountDoesNotLoseTheCache() = runBlocking {
        val l = ProviderLocations(Provider.GEONODE, cached())
        l.refresh(null)
        assertEquals(CatalogSource.BUILT_IN, l.catalog.value.source)
        assertTrue(l.catalog.value.countries.size > 200 && !l.catalog.value.loading)
        l.refresh(account)
        assertEquals(CatalogSource.CACHED, l.catalog.value.source)
        assertEquals(null, l.catalog.value.error)
    }

    @Test fun withoutACacheItIsTheBuiltInList() = runBlocking {
        val l = ProviderLocations(Provider.GENERIC, java.io.File(dir.root, "none.json"))
        l.load()
        assertEquals(CatalogSource.BUILT_IN, l.catalog.value.source)
        assertTrue(l.catalog.value.countries.isNotEmpty())
    }
}
