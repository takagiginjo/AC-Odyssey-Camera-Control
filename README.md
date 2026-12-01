# Odyssey Camera Control v0.3

Experimental ReShade 6.8.0 full-add-on diagnostic. No Forge edits and no external debugger. Does not override camera values. The previous v0.2 debugger experiment crashed the game; do not run it.

Save progress, close Odyssey, install OdysseyCameraControl.addon64 next to ACOdyssey.exe and start the game. Load into gameplay, open ReShade, expand Odyssey Camera Control, click Scan camera signature. If unique, click Install observation hook. Close the overlay, rotate camera, walk, sprint, aim. Return to overlay to check counters; send OdysseyCameraControl.log. If the game crashes, remove the add-on before relaunch. Do not dynamically unload during gameplay. Capture checkbox only stops sampling; restarting without the addon removes the hook.

The observation hook is manually activated; it changes executable instructions through a relocatable trampoline but does not change the original camera values, suppress writes, or modify Forge files. The candidate camera identity and FOV units remain unverified. Compilation and runtime stability are pending.

References: Frans Bouma (Otis_Inf), [Odyssey camera publication signature](https://github.com/FransBouma/InjectableGenericCameraSystem/tree/master/Cameras/AssassinsCreedOdyssey/InjectableGenericCameraSystem). Uses SafetyHook v0.7.0 (Boost license) and Zydis. Original probe implementation.
