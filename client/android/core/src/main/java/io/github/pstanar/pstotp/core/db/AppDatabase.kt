package io.github.pstanar.pstotp.core.db

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

/**
 * Room database for PsTotp.
 *
 * Stores encrypted vault entries and app settings.
 * The database file itself is NOT encrypted — vault entries contain
 * AES-GCM encrypted payloads that are only decryptable with the vault key.
 */
@Database(
    entities = [VaultEntryEntity::class, SettingsEntity::class, EntryUsageEntity::class],
    version = 4,
    exportSchema = false,
)
abstract class AppDatabase : RoomDatabase() {
    abstract fun vaultEntryDao(): VaultEntryDao
    abstract fun settingsDao(): SettingsDao
    abstract fun entryUsageDao(): EntryUsageDao

    companion object {
        @Volatile
        private var instance: AppDatabase? = null

        private val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE vault_entries ADD COLUMN entryVersion INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE vault_entries ADD COLUMN serverUpdatedAt TEXT")
            }
        }

        private val MIGRATION_2_3 = object : Migration(2, 3) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    "CREATE TABLE IF NOT EXISTS entry_usage (" +
                        "entryId TEXT NOT NULL PRIMARY KEY, " +
                        "lastUsedAt INTEGER NOT NULL, " +
                        "useCount INTEGER NOT NULL)",
                )
            }
        }

        private val MIGRATION_3_4 = object : Migration(3, 4) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE vault_entries ADD COLUMN changedHere INTEGER NOT NULL DEFAULT 0")
                // Until now nothing told why an entry is pending. To count it as changed makes a needless copy at worst.
                db.execSQL("UPDATE vault_entries SET changedHere = pendingSync")
            }
        }

        fun getInstance(context: Context): AppDatabase {
            return instance ?: synchronized(this) {
                instance ?: build(context, "pstotp.db").also { instance = it }
            }
        }

        fun build(context: Context, name: String): AppDatabase =
            Room.databaseBuilder(context.applicationContext, AppDatabase::class.java, name)
                .addMigrations(MIGRATION_1_2, MIGRATION_2_3, MIGRATION_3_4)
                .build()
    }
}
