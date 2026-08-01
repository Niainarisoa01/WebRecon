package com.webrecon.data

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.Query

@Dao
interface ScanDao {
    @Insert
    suspend fun insert(entity: ScanEntity): Long

    @Query("SELECT * FROM scans ORDER BY timestamp DESC")
    suspend fun getAll(): List<ScanEntity>

    @Query("DELETE FROM scans")
    suspend fun clearAll()

    @Query("DELETE FROM scans WHERE id = :id")
    suspend fun delete(id: Long)
}
