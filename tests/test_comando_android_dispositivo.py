"""Regressões 2026-12-22: dispositivo Android/assinatura/release.

Sonda local provou que passavam sem aprovação: "adb install/
uninstall/root/remount/reboot", "adb shell pm uninstall/clear",
"adb shell settings put", "fastboot flash/erase/oem unlock",
"keytool -genkeypair" (chave de assinatura), "apksigner sign"/
"jarsigner" (assina APK), "./gradlew assembleRelease/
bundleRelease" (APK/AAB de produção) e "bundletool build-apks
--ks". Leitura/debug seguem permitidos. Tudo local, sem rede,
só nomes fictícios.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from lume_fabrica.security import PolicyError, assert_command_safe


class ComandoAndroidDispositivoTest(unittest.TestCase):
    def test_adb_escrita_bloqueado(self):
        for command in (
            "adb install app.apk",
            "adb install -r app.apk",
            "adb -s emulator-5554 install app.apk",
            "adb uninstall com.exemplo.app",
            "adb root",
            "adb remount",
            "adb reboot bootloader",
            "adb sideload ota.zip",
            "adb shell pm uninstall com.exemplo.app",
            "adb shell pm clear com.exemplo.app",
            "adb shell pm grant com.exemplo.app android.permission.CAMERA",
            "adb shell settings put global adb_enabled 1",
            "adb shell appops set com.exemplo.app CAMERA allow",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_fastboot_bloqueado(self):
        for command in (
            "fastboot flash boot boot.img",
            "fastboot erase userdata",
            "fastboot format userdata",
            "fastboot oem unlock",
            "fastboot flashing unlock",
            "fastboot boot recovery.img",
            "fastboot update update.zip",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_assinatura_bloqueada(self):
        for command in (
            "keytool -genkeypair -keystore release.jks -alias app",
            "keytool -genkey -keystore release.jks -alias app",
            "keytool -delete -keystore release.jks -alias app",
            "apksigner sign --ks release.jks app.apk",
            "jarsigner -keystore release.jks app.apk app",
            "bundletool build-apks --bundle=app.aab --ks=release.jks",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_release_bloqueado(self):
        for command in (
            "./gradlew assembleRelease",
            "./gradlew bundleRelease",
            "./gradlew assemblePlayRelease",
            "./gradlew :app:assembleRelease",
            "gradle packageRelease",
        ):
            with self.subTest(command=command):
                with self.assertRaises(PolicyError):
                    assert_command_safe(command)

    def test_leitura_e_debug_permitidos(self):
        for command in (
            "adb devices",
            "adb shell getprop ro.build.version.release",
            "adb shell pm list packages",
            "adb logcat -d",
            "fastboot devices",
            "fastboot getvar product",
            "./gradlew assembleDebug",
            "./gradlew testDebugUnitTest",
            "./gradlew testReleaseUnitTest",
            "keytool -list -keystore debug.jks",
            "apksigner verify app.apk",
            "jarsigner -verify app.apk",
            "bundletool build-apks --bundle=app.aab --output=app.apks",
        ):
            with self.subTest(command=command):
                assert_command_safe(command)

    def test_perigoso_bloqueado_sem_valvula_aprovado(self):
        with self.assertRaises(PolicyError):
            assert_command_safe("adb install app.apk")
        with self.assertRaises(PolicyError):
            assert_command_safe("./gradlew assembleRelease")


if __name__ == "__main__":
    unittest.main()
