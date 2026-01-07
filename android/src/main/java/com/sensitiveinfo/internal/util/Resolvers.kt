package com.sensitiveinfo.internal.util

import android.content.Context
import androidx.biometric.BiometricManager.Authenticators

/**
 * Maps enum access control identifiers to stored preference strings.
 */
private fun accessControlPreferenceName(policy: AccessControlLegacy): String {
    return when (policy) {
        AccessControlLegacy.SECUREENCLAVEBIOMETRY -> "secureEnclaveBiometry"
        AccessControlLegacy.BIOMETRYCURRENTSET -> "biometryCurrentSet"
        AccessControlLegacy.BIOMETRYANY -> "biometryAny"
        AccessControlLegacy.DEVICEPASSCODE -> "devicePasscode"
        AccessControlLegacy.NONE -> "none"
    }
}

/**
 * Resolves service names consistently across the platform.
 *
 * Service names provide namespacing for secrets - different services
 * keep their secrets isolated from each other.
 *
 * **Default behavior**:
 * - If no service specified → Use app package name (app-wide default)
 * - If service specified → Use exactly that name
 *
 * This ensures consistency and predictability across API calls.
 */
object ServiceNameResolverLegacy {

    /**
     * Resolves a service name to a concrete value.
     *
     * @param context Android context (used to get default package name)
     * @param serviceHint Optional service name (if null, uses app package)
     * @return Resolved service name (never null)
     *
     * @example
     * ```kotlin
     * // No service specified
     * val svc1 = ServiceNameResolverLegacy.resolve(context, null)
     * // Returns: "com.example.myapp"
     *
     * // Service specified
     * val svc2 = ServiceNameResolverLegacy.resolve(context, "auth")
     * // Returns: "auth"
     * ```
     */
    fun resolve(context: Context, serviceHint: String?): String {
        return serviceHint ?: context.packageName ?: "default"
    }
}

/**
 * Maps user-facing API parameters to internal configuration.
 *
 * Provides sensible defaults and validates user input.
 */
object AccessControlResolverLegacy {

    /**
     * Resolves access control preference to concrete configuration.
     *
     * Maps high-level options like "secureEnclaveBiometry" to specific
     * device capabilities and fallback strategies.
     *
     * @param preference User-requested access control (e.g., "secureEnclaveBiometry")
     * @return Resolved configuration with defaults applied
     *
     * @example
     * ```kotlin
     * val config = AccessControlResolverLegacy.resolve("secureEnclaveBiometry")
     * // Returns config with biometric + device credential fallback
     * ```
     */
    fun resolve(preference: String?): AccessControlConfigLegacy {
        return when (preference) {
            "secureEnclaveBiometry" -> AccessControlConfigLegacy(
                policy = AccessControlLegacy.SECUREENCLAVEBIOMETRY,
                requireBiometric = true,
                requireDeviceCredential = true,
                allowedAuthenticators = Authenticators.BIOMETRIC_STRONG or Authenticators.DEVICE_CREDENTIAL,
                useStrongBox = true,
                invalidateOnEnrollment = true,
                securityLevel = SecurityLevelLegacy.STRONGBOX
            )
            "biometryCurrentSet" -> AccessControlConfigLegacy(
                policy = AccessControlLegacy.BIOMETRYCURRENTSET,
                requireBiometric = true,
                requireDeviceCredential = false,
                allowedAuthenticators = Authenticators.BIOMETRIC_STRONG,
                useStrongBox = false,
                invalidateOnEnrollment = true,
                securityLevel = SecurityLevelLegacy.BIOMETRY
            )
            "biometryAny" -> AccessControlConfigLegacy(
                policy = AccessControlLegacy.BIOMETRYANY,
                requireBiometric = true,
                requireDeviceCredential = false,
                allowedAuthenticators = Authenticators.BIOMETRIC_WEAK,
                useStrongBox = false,
                invalidateOnEnrollment = false,
                securityLevel = SecurityLevelLegacy.BIOMETRY
            )
            "devicePasscode" -> AccessControlConfigLegacy(
                policy = AccessControlLegacy.DEVICEPASSCODE,
                requireBiometric = false,
                requireDeviceCredential = true,
                allowedAuthenticators = Authenticators.DEVICE_CREDENTIAL,
                useStrongBox = true,
                invalidateOnEnrollment = false,
                securityLevel = SecurityLevelLegacy.DEVICECREDENTIAL
            )
            "none" -> AccessControlConfigLegacy(
                policy = AccessControlLegacy.NONE,
                requireBiometric = false,
                requireDeviceCredential = false,
                allowedAuthenticators = 0,
                useStrongBox = false,
                invalidateOnEnrollment = false,
                securityLevel = SecurityLevelLegacy.SOFTWARE
            )
            else -> {
                // Default to strongest configuration available
                AccessControlConfigLegacy(
                    policy = AccessControlLegacy.SECUREENCLAVEBIOMETRY,
                    requireBiometric = true,
                    requireDeviceCredential = true,
                    allowedAuthenticators = Authenticators.BIOMETRIC_STRONG or Authenticators.DEVICE_CREDENTIAL,
                    useStrongBox = true,
                    invalidateOnEnrollment = true,
                    securityLevel = SecurityLevelLegacy.STRONGBOX
                )
            }
        }
    }
}

/**
 * Access control configuration resolved from user preference.
 */
data class AccessControlConfigLegacy(
    val policy: AccessControlLegacy,
    val requireBiometric: Boolean,
    val requireDeviceCredential: Boolean,
    val allowedAuthenticators: Int,
    val useStrongBox: Boolean,
    val invalidateOnEnrollment: Boolean,
    val securityLevel: SecurityLevelLegacy
) {
    val requiresAuthentication: Boolean
        get() = requireBiometric || requireDeviceCredential

    fun withStrongBoxPreference(enabled: Boolean): AccessControlConfigLegacy {
        val newUseStrongBox = useStrongBox && enabled
        val newSecurityLevel = if (newUseStrongBox) {
            securityLevel
        } else {
            when (policy) {
                AccessControlLegacy.SECUREENCLAVEBIOMETRY -> SecurityLevelLegacy.BIOMETRY
                else -> securityLevel
            }
        }

        return copy(
            useStrongBox = newUseStrongBox,
            securityLevel = newSecurityLevel
        )
    }

    fun preferenceName(): String = accessControlPreferenceName(policy)
}

/**
 * Detects available security features on the current device.
 *
 * Use to determine which features can be offered to the user.
 */
object SecurityAvailabilityResolverLegacy {

    /**
     * Detects available security capabilities.
     *
     * @param context Android context
     * @return Availability status of security features
     *
     * @example
     * ```kotlin
     * val avail = SecurityAvailabilityResolverLegacy.detect(context)
     * if (avail.hasStrongBox) {
     *   enableStrongBoxOption()
     * }
     * ```
     */
    fun detect(context: Context): SecurityAvailabilityLegacy {
        // TODO: Implement biometric availability detection
        // For now, return conservative defaults
        return SecurityAvailabilityLegacy(
            hasStrongBox = true,  // Most Android 9+ devices have it
            hasBiometric = false,  // TODO: Check via BiometricManager
            hasDeviceCredential = false  // TODO: Check via KeyguardManager
        )
    }
}

/**
 * Available security features on the device.
 */
data class SecurityAvailabilityLegacy(
    val hasStrongBox: Boolean,
    val hasBiometric: Boolean,
    val hasDeviceCredential: Boolean
)
