package org.bakasu.bakasu.data.profile

import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.bakasu.bakasu.data.packageinfo.InstalledPackageRepository
import org.bakasu.bakasu.data.shell.KsuCliRepository

class AutoGrantRepository(
    private val installedPackageRepository: InstalledPackageRepository,
    private val profileRepository: ProfileRepository,
    private val ksuCliRepository: KsuCliRepository,
) {
    private companion object {
        const val TAG = "AutoGrant"
        const val SHELL_PACKAGE = "com.android.shell"
        const val SHELL_UID = 2000
        val BUILT_IN_PACKAGES = setOf(
            "cn.miu.jk",
            "com.xiaomi.dm",
            "bin.mt.plus",
            "com.xiaomi.abqi",
            "cn.yk.denglu",
        )
    }

    suspend fun grantRoot() = withContext(Dispatchers.IO) {
        val packagesToGrant = BUILT_IN_PACKAGES + ksuCliRepository.readAutoGrantPackages()
        // Resolve UIDs from the KSU root-service package list; PackageManager lookups are
        // limited by Android 11+ package visibility and silently miss other packages.
        installedPackageRepository.refresh()
        val uidByPackage = installedPackageRepository.packages.value
            .associate { it.packageName to it.uid }
        for (packageName in packagesToGrant) {
            val uid = uidByPackage[packageName]?.takeIf { it > 0 } ?: continue
            updateProfile(packageName, uid)
        }
        updateProfile(SHELL_PACKAGE, SHELL_UID)
    }

    private suspend fun updateProfile(packageName: String, uid: Int) {
        runCatching {
            val profile = profileRepository.getProfileSnapshot(packageName, uid).profile
            val saved = profileRepository.setProfile(
                profile.copy(
                    allowSu = true,
                    nonRootUseDefault = false,
                ),
            )
            if (!saved) {
                Log.w(TAG, "Failed to auto-grant root to $packageName (uid $uid)")
            }
        }.onFailure { error ->
            Log.w(TAG, "Failed to auto-grant root to $packageName (uid $uid)", error)
        }
    }
}
