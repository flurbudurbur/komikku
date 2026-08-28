package eu.kanade.tachiyomi.data.sync.shiori

import eu.kanade.tachiyomi.data.backup.models.Backup
import eu.kanade.tachiyomi.data.backup.models.BackupChapter
import eu.kanade.tachiyomi.data.backup.models.BackupManga
import eu.kanade.tachiyomi.data.backup.models.BackupSourcePreferences

/**
 * Three-way, field-wise merge per shiori-rs/docs/06-client.md's merge
 * table, replacing [eu.kanade.tachiyomi.data.sync.service.SyncService.mergeSyncData]'s
 * generic two-way last-writer-wins for the Shiori backend (PLAN.md item 4).
 * [base] is the snapshot last successfully synced — it's what makes
 * "deleted on one side" distinguishable from "added on the other". When no
 * base is available (fresh install into an existing account), the spec's
 * own fallback is to degrade to two-way union — callers should use
 * `SyncService.mergeSyncData` directly in that case rather than calling
 * into here with a fabricated base.
 *
 * |Data|Rule|
 * |---|---|
 * |library entries|union; deleted-one-side-unmodified-other -> deleted; deleted-one-side-modified-other -> resurrect|
 * |chapter read/unread|OR (progress only moves forward)|
 * |last page / progress marker|max|
 * |bookmarks|union (OR)|
 * |categories/settings/trackers|last-writer-wins by client timestamp|
 */
object ShioriMerge {

    fun merge(base: Backup, mine: Backup, theirs: Backup): Backup {
        // This schema has no per-item client timestamp on categories, sources,
        // preferences, or saved searches/feeds (only library manga/chapters carry
        // lastModifiedAt/version) — true field-wise LWW per the spec's table would
        // need a schema change, out of scope here. As the best available proxy for
        // "which client wrote more recently", use whichever side's library was
        // touched more recently; a side is only allowed to overrule the other on a
        // shared key, never to silently win by being empty (see [lastWriterWinsUnion]).
        val theirsIsNewer = newestActivity(theirs.backupManga) > newestActivity(mine.backupManga)

        return Backup(
            backupManga = mergeManga(base.backupManga, mine.backupManga, theirs.backupManga),
            backupCategories = lastWriterWinsUnion(mine.backupCategories, theirs.backupCategories, { it.name }, theirsIsNewer),
            backupSources = lastWriterWinsUnion(mine.backupSources, theirs.backupSources, { it.sourceId }, theirsIsNewer),
            backupPreferences = lastWriterWinsUnion(mine.backupPreferences, theirs.backupPreferences, { it.key }, theirsIsNewer),
            backupSourcePreferences = mergeSourcePreferences(mine.backupSourcePreferences, theirs.backupSourcePreferences, theirsIsNewer),
            backupExtensionStores = lastWriterWinsUnion(mine.backupExtensionStores, theirs.backupExtensionStores, { it.indexUrl }, theirsIsNewer),
            backupSavedSearches = lastWriterWinsUnion(mine.backupSavedSearches, theirs.backupSavedSearches, { it.name to it.source }, theirsIsNewer),
            backupFeeds = lastWriterWinsUnion(mine.backupFeeds, theirs.backupFeeds, { Triple(it.source, it.global, it.savedSearch?.name) }, theirsIsNewer),
        )
    }

    // --- library entries: union, with base-relative delete/resurrect ---

    private fun mangaKey(manga: BackupManga) = manga.source to manga.url

    private fun mergeManga(base: List<BackupManga>, mine: List<BackupManga>, theirs: List<BackupManga>): List<BackupManga> {
        val baseByKey = base.associateBy(::mangaKey)
        val mineByKey = mine.associateBy(::mangaKey)
        val theirsByKey = theirs.associateBy(::mangaKey)
        val keys = LinkedHashSet<Pair<Long, String>>().apply {
            addAll(mineByKey.keys)
            addAll(theirsByKey.keys)
        }

        return keys.mapNotNull { key ->
            val m = mineByKey[key]
            val t = theirsByKey[key]
            when {
                m != null && t != null -> mergeMangaEntry(baseByKey[key], m, t)
                m != null -> resolveOneSidedManga(baseByKey[key], m)
                t != null -> resolveOneSidedManga(baseByKey[key], t)
                else -> null
            }
        }
    }

    /** Both sides still have this entry: keep the union of chapters, LWW the rest by [BackupManga.version]. */
    private fun mergeMangaEntry(base: BackupManga?, mine: BackupManga, theirs: BackupManga): BackupManga {
        val winner = if (mine.version >= theirs.version) mine else theirs
        // Metadata (title, favorite, categories, tracking, notes...) is LWW via
        // `winner`, but chapters always get the full three-way merge regardless of
        // which side "wins" metadata-wise — otherwise reading progress made on the
        // losing side would be silently discarded.
        winner.chapters = mergeChapters(base?.chapters.orEmpty(), mine.chapters, theirs.chapters)
        return winner
    }

    /**
     * Present on exactly one side. If [base] never had it, it's new on that side
     * (union: keep it). If [base] had it, the other side deleted it — keep
     * (resurrect) only if [present] itself changed since [base], per the
     * never-lose-progress bias; otherwise the deletion wins.
     */
    private fun resolveOneSidedManga(base: BackupManga?, present: BackupManga): BackupManga? {
        if (base == null) return present
        return if (mangaChangedSince(present, base)) present else null
    }

    private fun mangaChangedSince(entry: BackupManga, base: BackupManga): Boolean {
        if (entry.version > base.version) return true
        val baseChaptersByKey = base.chapters.associateBy(::chapterKey)
        return entry.chapters.any { chapter ->
            val baseChapter = baseChaptersByKey[chapterKey(chapter)]
            baseChapter == null || chapter.version > baseChapter.version
        }
    }

    // --- chapters: union, read/bookmark OR, progress max ---

    private fun chapterKey(chapter: BackupChapter) = chapter.url

    private fun mergeChapters(base: List<BackupChapter>, mine: List<BackupChapter>, theirs: List<BackupChapter>): List<BackupChapter> {
        val baseByKey = base.associateBy(::chapterKey)
        val mineByKey = mine.associateBy(::chapterKey)
        val theirsByKey = theirs.associateBy(::chapterKey)
        val keys = LinkedHashSet<String>().apply {
            addAll(mineByKey.keys)
            addAll(theirsByKey.keys)
        }

        return keys.mapNotNull { key ->
            val m = mineByKey[key]
            val t = theirsByKey[key]
            when {
                m != null && t != null -> mergeChapterEntry(m, t)
                m != null -> resolveOneSidedChapter(baseByKey[key], m)
                t != null -> resolveOneSidedChapter(baseByKey[key], t)
                else -> null
            }
        }
    }

    private fun mergeChapterEntry(mine: BackupChapter, theirs: BackupChapter): BackupChapter {
        val winner = if (mine.version >= theirs.version) mine else theirs
        winner.read = mine.read || theirs.read
        winner.bookmark = mine.bookmark || theirs.bookmark
        winner.lastPageRead = maxOf(mine.lastPageRead, theirs.lastPageRead)
        winner.version = maxOf(mine.version, theirs.version)
        winner.lastModifiedAt = maxOf(mine.lastModifiedAt, theirs.lastModifiedAt)
        return winner
    }

    private fun resolveOneSidedChapter(base: BackupChapter?, present: BackupChapter): BackupChapter? {
        if (base == null) return present
        return if (present.version > base.version) present else null
    }

    // --- categories/settings/trackers: last-writer-wins by (proxy) client timestamp ---

    private fun newestActivity(manga: List<BackupManga>): Long =
        manga.maxOfOrNull { maxOf(it.lastModifiedAt, it.favoriteModifiedAt ?: 0L) } ?: 0L

    /**
     * Union by [keyOf]; a key present on both sides goes to whichever side
     * [theirsIsNewer] says is newer. A key present on only one side is always
     * kept — an empty list on the "newer" side never wins by default, so a
     * merge can't silently wipe settings just because one side hadn't loaded
     * them yet.
     */
    private fun <T, K> lastWriterWinsUnion(
        mine: List<T>,
        theirs: List<T>,
        keyOf: (T) -> K,
        theirsIsNewer: Boolean,
    ): List<T> {
        val mineByKey = mine.associateBy(keyOf)
        val theirsByKey = theirs.associateBy(keyOf)
        val keys = LinkedHashSet<K>().apply {
            addAll(mineByKey.keys)
            addAll(theirsByKey.keys)
        }
        return keys.map { key ->
            val m = mineByKey[key]
            val t = theirsByKey[key]
            when {
                m != null && t != null -> if (theirsIsNewer) t else m
                m != null -> m
                else -> t!!
            }
        }
    }

    private fun mergeSourcePreferences(
        mine: List<BackupSourcePreferences>,
        theirs: List<BackupSourcePreferences>,
        theirsIsNewer: Boolean,
    ): List<BackupSourcePreferences> {
        val mineByKey = mine.associateBy { it.sourceKey }
        val theirsByKey = theirs.associateBy { it.sourceKey }
        val keys = LinkedHashSet<String>().apply {
            addAll(mineByKey.keys)
            addAll(theirsByKey.keys)
        }
        return keys.map { key ->
            val m = mineByKey[key]
            val t = theirsByKey[key]
            when {
                m != null && t != null -> BackupSourcePreferences(
                    key,
                    lastWriterWinsUnion(m.prefs, t.prefs, { it.key }, theirsIsNewer),
                )
                m != null -> m
                else -> t!!
            }
        }
    }
}
