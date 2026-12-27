package com.chuyuuuu.rill

import android.app.Application
import com.chuyuuuu.rill.data.RillRepository

class RillApplication : Application() {
    lateinit var repository: RillRepository
        private set

    override fun onCreate() {
        super.onCreate()
        repository = RillRepository(this)
    }
}
