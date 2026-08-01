package com.webrecon.data

import androidx.room.Entity
import androidx.room.PrimaryKey

/**
 * One persisted scan. The full `ReconResult` is stored as its JSON blob
 * (`reconResultToJson` / `reconResultFromJson` round-trip via the Rust core),
 * with denormalized columns for fast listing without parsing.
 */
@Entity(tableName = "scans")
data class ScanEntity(
    @PrimaryKey(autoGenerate = true)
    val id: Long = 0,
    val target: String,
    val timestamp: Long,
    val durationMs: Long,
    val errorCount: Int,
    val json: String
)
