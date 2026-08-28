package eu.kanade.tachiyomi.data.sync.shiori

import eu.kanade.tachiyomi.data.backup.models.Backup
import eu.kanade.tachiyomi.data.backup.models.BackupCategory
import eu.kanade.tachiyomi.data.backup.models.BackupChapter
import eu.kanade.tachiyomi.data.backup.models.BackupManga
import io.kotest.matchers.collections.shouldContainExactlyInAnyOrder
import io.kotest.matchers.shouldBe
import org.junit.jupiter.api.Test

/**
 * Exercises [ShioriMerge] against shiori-rs/docs/06-client.md's merge table
 * (PLAN.md item 4): union + delete/resurrect for library entries, OR/max
 * for chapter progress, and LWW for categories.
 */
class ShioriMergeTest {

    private fun manga(url: String, version: Long = 1, chapters: List<BackupChapter> = emptyList()) = BackupManga(
        source = 1L,
        url = url,
        title = url,
        version = version,
        chapters = chapters,
    )

    private fun chapter(url: String, read: Boolean = false, lastPageRead: Long = 0, version: Long = 1, bookmark: Boolean = false) =
        BackupChapter(url = url, name = url, read = read, lastPageRead = lastPageRead, version = version, bookmark = bookmark)

    private fun backup(manga: List<BackupManga> = emptyList(), categories: List<BackupCategory> = emptyList()) =
        Backup(backupManga = manga, backupCategories = categories)

    @Test
    fun `new entry on either side is kept (union)`() {
        val base = backup()
        val mine = backup(manga = listOf(manga("a")))
        val theirs = backup(manga = listOf(manga("b")))

        val result = ShioriMerge.merge(base, mine, theirs)

        result.backupManga.map { it.url } shouldContainExactlyInAnyOrder listOf("a", "b")
    }

    @Test
    fun `entry deleted on one side and unmodified on the other is dropped`() {
        val entry = manga("a", version = 1)
        val base = backup(manga = listOf(entry))
        val mine = backup(manga = listOf(entry)) // unchanged since base
        val theirs = backup(manga = emptyList()) // deleted

        val result = ShioriMerge.merge(base, mine, theirs)

        result.backupManga shouldBe emptyList()
    }

    @Test
    fun `entry deleted on one side but modified on the other is resurrected`() {
        val base = backup(manga = listOf(manga("a", version = 1)))
        val mine = backup(manga = listOf(manga("a", version = 2))) // modified locally
        val theirs = backup(manga = emptyList()) // deleted remotely

        val result = ShioriMerge.merge(base, mine, theirs)

        result.backupManga.map { it.url } shouldBe listOf("a")
    }

    @Test
    fun `chapter read and bookmark are OR'd, progress takes the max`() {
        val mineChapter = chapter("c1", read = true, lastPageRead = 5, bookmark = false, version = 1)
        val theirsChapter = chapter("c1", read = false, lastPageRead = 12, bookmark = true, version = 2)
        val base = backup(manga = listOf(manga("a", chapters = listOf(chapter("c1", version = 0)))))
        val mine = backup(manga = listOf(manga("a", version = 1, chapters = listOf(mineChapter))))
        val theirs = backup(manga = listOf(manga("a", version = 2, chapters = listOf(theirsChapter))))

        val result = ShioriMerge.merge(base, mine, theirs)

        val merged = result.backupManga.single().chapters.single()
        merged.read shouldBe true
        merged.bookmark shouldBe true
        merged.lastPageRead shouldBe 12
    }

    @Test
    fun `categories present on only one side are always kept`() {
        val catA = BackupCategory(name = "A")
        val catB = BackupCategory(name = "B")
        val base = backup()
        val mine = backup(categories = listOf(catA))
        val theirs = backup(categories = listOf(catB))

        val result = ShioriMerge.merge(base, mine, theirs)

        result.backupCategories.map { it.name } shouldContainExactlyInAnyOrder listOf("A", "B")
    }

    @Test
    fun `chapter new since base on one side is kept even if absent on the other`() {
        val base = backup(manga = listOf(manga("a", chapters = emptyList())))
        val mine = backup(manga = listOf(manga("a", version = 1, chapters = listOf(chapter("c1", version = 1)))))
        val theirs = backup(manga = listOf(manga("a", version = 1, chapters = emptyList())))

        val result = ShioriMerge.merge(base, mine, theirs)

        result.backupManga.single().chapters.map { it.url } shouldBe listOf("c1")
    }
}
