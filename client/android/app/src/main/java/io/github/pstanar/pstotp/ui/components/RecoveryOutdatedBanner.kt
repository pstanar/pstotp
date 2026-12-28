package io.github.pstanar.pstotp.ui.components

import androidx.compose.runtime.Composable

/** Warns that account recovery would fail until new recovery codes are made. */
@Composable
fun RecoveryOutdatedBanner(onClick: () -> Unit) = WarningBanner(
    text = "Your recovery codes no longer work, because your password was reset or changed " +
        "after they were made. Without new ones you could lose your vault if you lose your devices. " +
        "Tap to make new ones.",
    onClick = onClick,
)
