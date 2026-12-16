package io.github.pstanar.pstotp.core.model

object DeviceRules {

    /**
     * Whether a device in the Devices list can be revoked from here.
     *
     * Only an approved device other than this one: revoking is how a lost phone is cut off from another device,
     * while revoking the device in use would just sign the user out. A pending device is approved or rejected, and
     * a revoked one is already done. If this device's own id is not known, no device can be told apart as "this
     * one", so none is offered for revoking.
     */
    fun canRevoke(status: String, deviceId: String, thisDeviceId: String?): Boolean =
        thisDeviceId != null && status == "approved" && deviceId != thisDeviceId

    /** Whether [deviceId] is the device the app is running on. */
    fun isThisDevice(deviceId: String, thisDeviceId: String?): Boolean =
        thisDeviceId != null && deviceId == thisDeviceId
}
