@rem Foundry starts this file as its compiler. It runs the pinned solc without the --allow-paths and --base-path that
@rem Foundry adds: solc would look at the root of the drive for them, and the sandbox refuses that. Nothing is lost,
@rem because Foundry sends the text of every source file.
@if "%~1"=="--version" ("%~dp0..\solc\solc.exe" --version) else ("%~dp0..\solc\solc.exe" --standard-json)
