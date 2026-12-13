@rem ClarityNet by LucidaraSoft (https://lucidarasoft.com)
@rem Author: Oshan Pitigala
@rem SPDX-License-Identifier: Apache-2.0
@rem The claritynet command (the installer puts this folder on the PATH). start /wait waits for ClarityNet.exe, so its
@rem output comes before the next prompt, its exit code is kept, and keys go to it.
@start "" /wait "%~dp0..\ClarityNet.exe" %*
@exit /b %errorlevel%
