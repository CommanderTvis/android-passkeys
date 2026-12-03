package dev.localpasskeys.verifier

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

/** One account with one WebAuthn user handle per kind, so registering one kind never replaces the other. */
@Entity(tableName = "accounts")
data class AccountEntity(
    @PrimaryKey val name: String,
    /** base64url */
    val classicHandle: String,
    /** base64url */
    val postQuantumHandle: String,
) {
    fun handle(kind: CredentialKind) = if (kind == CredentialKind.CLASSIC) classicHandle else postQuantumHandle
}

/** A registration that passed every check. Nothing here is secret. */
@Entity(tableName = "credentials", indices = [Index("account")])
data class RegisteredEntity(
    /** base64url */
    @PrimaryKey val credentialId: String,
    val account: String,
    val kind: CredentialKind,
    val alg: CoseAlgorithm,
    val securityLevel: SecurityLevel,
    /** base64url */
    val publicKeyCose: String,
    val signCount: Long,
    val createdAt: Long,
    val lastUsedAt: Long?,
)

@Dao
interface VerifierDao {
    @Query("SELECT * FROM accounts WHERE name = :name")
    suspend fun account(name: String): AccountEntity?

    @Upsert
    suspend fun upsertAccount(a: AccountEntity)

    @Query("SELECT * FROM credentials WHERE account = :account ORDER BY createdAt DESC")
    fun credentials(account: String): Flow<List<RegisteredEntity>>

    @Query("SELECT * FROM credentials WHERE account = :account")
    suspend fun credentialsNow(account: String): List<RegisteredEntity>

    @Upsert
    suspend fun upsert(c: RegisteredEntity)

    @Query("DELETE FROM credentials WHERE credentialId = :id")
    suspend fun delete(id: String)
}

@Database(entities = [AccountEntity::class, RegisteredEntity::class], version = 1, exportSchema = false)
abstract class VerifierDatabase : RoomDatabase() {
    abstract fun dao(): VerifierDao

    companion object {
        @Volatile private var instance: VerifierDatabase? = null

        fun get(context: Context): VerifierDatabase = instance ?: synchronized(this) {
            instance ?: Room.databaseBuilder(context.applicationContext, VerifierDatabase::class.java, "verifier.db").build().also { instance = it }
        }
    }
}
