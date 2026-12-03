package dev.localpasskeys.provider

import android.content.Context
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.Upsert
import dev.localpasskeys.webauthn.CoseAlgorithm
import dev.localpasskeys.webauthn.CredentialKind
import dev.localpasskeys.webauthn.SecurityLevel
import kotlinx.coroutines.flow.Flow

/** Metadata only. The private key stays in Keystore under [keyAlias]. */
@Entity(tableName = "credentials", indices = [Index("rpId")])
data class CredentialEntity(
    /** base64url */
    @PrimaryKey val credentialId: String,
    val rpId: String,
    /** base64url */
    val userHandle: String,
    val userName: String,
    val userDisplayName: String,
    val kind: CredentialKind,
    val alg: CoseAlgorithm,
    val securityLevel: SecurityLevel,
    val keyAlias: String,
    val signCount: Long,
    val createdAt: Long,
    val lastUsedAt: Long?,
)

@Dao
interface CredentialDao {
    @Query("SELECT * FROM credentials ORDER BY createdAt DESC")
    fun all(): Flow<List<CredentialEntity>>

    @Query("SELECT * FROM credentials WHERE rpId = :rpId ORDER BY lastUsedAt DESC, createdAt DESC")
    suspend fun forRp(rpId: String): List<CredentialEntity>

    @Query("SELECT * FROM credentials WHERE credentialId = :id")
    suspend fun byId(id: String): CredentialEntity?

    @Query("SELECT * FROM credentials WHERE rpId = :rpId AND userHandle = :userHandle")
    suspend fun forUser(rpId: String, userHandle: String): List<CredentialEntity>

    @Upsert
    suspend fun upsert(c: CredentialEntity)

    @Query("DELETE FROM credentials WHERE credentialId = :id")
    suspend fun delete(id: String)
}

@Database(entities = [CredentialEntity::class], version = 1, exportSchema = false)
abstract class CredentialDatabase : RoomDatabase() {
    abstract fun credentials(): CredentialDao

    companion object {
        @Volatile private var instance: CredentialDatabase? = null

        fun get(context: Context): CredentialDatabase = instance ?: synchronized(this) {
            instance ?: Room.databaseBuilder(context.applicationContext, CredentialDatabase::class.java, "credentials.db").build().also { instance = it }
        }
    }
}

/** Deletes a credential and its Keystore key together. */
suspend fun CredentialDao.forget(c: CredentialEntity) {
    KeyVault.delete(c.keyAlias)
    delete(c.credentialId)
}
