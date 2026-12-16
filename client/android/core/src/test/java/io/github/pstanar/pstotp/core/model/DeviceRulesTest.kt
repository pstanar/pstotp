package io.github.pstanar.pstotp.core.model

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DeviceRulesTest {

    private val me = "device-me"
    private val other = "device-other"

    @Test
    fun `another approved device can be revoked`() {
        // How a lost phone is cut off from a second device.
        assertTrue(DeviceRules.canRevoke("approved", other, me))
    }

    @Test
    fun `this device cannot be revoked from here`() {
        assertFalse(DeviceRules.canRevoke("approved", me, me))
    }

    @Test
    fun `a pending or an already revoked device is not revoked`() {
        assertFalse(DeviceRules.canRevoke("pending", other, me))
        assertFalse(DeviceRules.canRevoke("revoked", other, me))
        assertFalse(DeviceRules.canRevoke("rejected", other, me))
    }

    @Test
    fun `nothing is revocable when this device's own id is not known`() {
        assertFalse(DeviceRules.canRevoke("approved", other, null))
    }

    @Test
    fun `this device is recognised by its id`() {
        assertTrue(DeviceRules.isThisDevice(me, me))
        assertFalse(DeviceRules.isThisDevice(other, me))
        assertFalse(DeviceRules.isThisDevice(me, null))
    }
}
