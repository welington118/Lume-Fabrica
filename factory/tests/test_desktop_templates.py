import unittest
import xml.etree.ElementTree as ET
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1] / "templates"


class DesktopTemplateStructureTests(unittest.TestCase):
    def test_windows_wpf_project_and_xaml_are_well_formed(self):
        project = ROOT / "windows-dotnet"
        csproj = ET.parse(project / "Lume.Windows.csproj").getroot()
        self.assertEqual(csproj.tag, "Project")
        self.assertTrue(any(node.text == "net10.0-windows" for node in csproj.iter("TargetFramework")))
        for name in ("App.xaml", "MainWindow.xaml"):
            ET.parse(project / name)
        code = (project / "MainWindow.xaml.cs").read_text(encoding="utf-8")
        self.assertIn("InitializeComponent();", code)

    def test_linux_gtk_template_declares_gtk4_and_entry_point(self):
        project = ROOT / "linux-gtk"
        cmake = (project / "CMakeLists.txt").read_text(encoding="utf-8")
        source = (project / "src" / "main.c").read_text(encoding="utf-8")
        self.assertIn("pkg_check_modules(GTK4 REQUIRED IMPORTED_TARGET gtk4)", cmake)
        self.assertIn("add_executable(lume-linux-app src/main.c)", cmake)
        self.assertIn("gtk_application_new", source)
        self.assertIn("g_application_run", source)

    def test_template_docs_state_validation_requirements(self):
        for relative in ("windows-dotnet/README.md", "linux-gtk/README.md"):
            content = (ROOT / relative).read_text(encoding="utf-8")
            self.assertIn("No ", content)
            self.assertIn("build", content.lower())


if __name__ == "__main__":
    unittest.main()
