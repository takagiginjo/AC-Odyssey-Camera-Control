# Assassin's Creed Odyssey — Camera Control

Experimental independent runtime camera project. No Forge changes. Goal: preserve native gameplay camera behavior while offering live framing adjustments.

## v0.1 — signature diagnostic
Start Odyssey, load into gameplay, extract the GitHub Actions artifact into a writable folder, and run probe.bat. Return OdysseyCameraProbe.log. No files need to be placed in the game directory. The probe opens the game with read-only process access and checks three exact instruction sequences in executable sections, logs RVAs, nearby bytes, PE timestamp, and match counts. It does not inject, attach a debugger, modify game memory, or capture live camera values yet. No administrator rights should be needed if the game and probe run under the same user and privilege level. If access fails, report the error; do not disable security software.

A unique signature is a prerequisite, not proof that the camera is active. Next stage: capture camera position/quaternion/FOV at the publication sequence, confirm gameplay state and update order, then test relative offsets with vanilla Forge files. Collision/fading behavior cannot be guaranteed until tested.

## Reference
Camera instruction signatures and candidate structure offsets (position 0x90, quaternion 0xA0, FOV 0xB0) from Frans Bouma (Otis_Inf), [InjectableGenericCameraSystem](https://github.com/FransBouma/InjectableGenericCameraSystem/tree/master/Cameras/AssassinsCreedOdyssey/InjectableGenericCameraSystem), Odyssey-specific implementation. Original probe code; no Goated DLLs distributed. Compilation and in-game compatibility pending verification.

## v0.2 live capture
Save progress before testing. Start probe.bat with game running, return to gameplay and rotate camera. Uses a temporary debugger and hardware breakpoint, restores debug slots and detaches, then samples candidate camera data for 45 seconds. Ctrl+C requests cleanup during attachment; do not forcibly close the probe. Q ends sampling. Debugging can fail or crash the game; do not bypass protection. Send the log. No camera override yet. Compilation and gameplay unverified.
