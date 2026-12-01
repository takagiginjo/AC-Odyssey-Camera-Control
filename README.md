# Odyssey Camera Control v0.3

Experimental ReShade 6.8.0 full-add-on diagnostic. No Forge edits and no external debugger. Does not override camera values. The previous v0.2 debugger experiment crashed the game; do not run it.

Save progress, close Odyssey, install OdysseyCameraControl.addon64 next to ACOdyssey.exe and start the game. Load into gameplay, open ReShade, expand Odyssey Camera Control, click Scan camera signature. If unique, click Install observation hook. Close the overlay, rotate camera, walk, sprint, aim. Return to overlay to check counters; send OdysseyCameraControl.log. If the game crashes, remove the add-on before relaunch. Do not dynamically unload during gameplay. Capture checkbox only stops sampling; restarting without the addon removes the hook.

The observation hook is manually activated; it changes executable instructions through a relocatable trampoline but does not change the original camera values, suppress writes, or modify Forge files. The candidate camera identity and FOV units remain unverified. Compilation and runtime stability are pending.

References: Frans Bouma (Otis_Inf), [Odyssey camera publication signature](https://github.com/FransBouma/InjectableGenericCameraSystem/tree/master/Cameras/AssassinsCreedOdyssey/InjectableGenericCameraSystem). Uses SafetyHook v0.7.0 (Boost license) and Zydis. Original probe implementation.

## v0.4 — live relative camera adjustments
The v0.3 hook was validated in gameplay. v0.4 adds opt-in register-only adjustments to the selected camera, preserving native quaternion and dynamic FOV. Install the addon, scan and install camera hook as before. Select the current camera in gameplay, then enable adjustments. Start with horizontal +/-0.25, vertical +/-0.15, distance +/-0.25, or FOV 110%, one control at a time. The assumed local +X right/+Y forward convention must be verified; reverse axes option is available. Positive distance is intended to move backward. Offsets are additive world units, not a true orbit radius multiplier. Restore defaults disables all overrides. A different camera pointer is ignored until explicitly selected. Do not use in cutscenes until tested; this version does not recognize camera states. No Forge edits; native collision and fading are not guaranteed with modified final position. No settings persistence yet. Compilation and gameplay are unverified.
