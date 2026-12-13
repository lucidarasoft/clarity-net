@rem ClarityNet by LucidaraSoft (https://lucidarasoft.com)
@rem Author: Oshan Pitigala
@rem SPDX-License-Identifier: Apache-2.0
@rem The claritynet command (the installer puts this folder on the PATH). A batch file waits for ClarityNet.exe, so its
@rem output comes before the next prompt, its exit code is kept, keys go to it, and a pipe or file gets its output.
@"%~dp0..\ClarityNet.exe" %*
@exit /b %errorlevel%
