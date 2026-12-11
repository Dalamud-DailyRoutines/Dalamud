using System.Globalization;
using System.IO;
using System.Reflection;
using Xunit;

namespace Dalamud.Test
{
    public class LocalizationTests
    {
        private readonly Localization localization;
        private string? currentLangCode;

        public LocalizationTests()
        {
            var workingDir = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location)!;
            this.localization = new Localization(workingDir, "dalamud_");
            this.localization.LocalizationChanged += code => this.currentLangCode = code;
        }

        [Fact]
        public void SetupWithFallbacks_EventInvoked()
        {
            this.localization.SetupWithFallbacks();
            Assert.Equal("en", this.currentLangCode);
        }

        [Fact]
        public void CurrentLanguageCode_UsesAppliedLanguageUnderInvariantCulture()
        {
            var directory = Directory.CreateTempSubdirectory();
            var originalCulture = CultureInfo.CurrentUICulture;
            try
            {
                File.WriteAllText(Path.Combine(directory.FullName, "dalamud_zh.json"), """{"TestKey":{"message":"Localized text"}}""");
                var localization = new Localization(directory.FullName, "dalamud_");
                CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("zh-CN");
                localization.SetupWithUiCulture();

                CultureInfo.CurrentUICulture = CultureInfo.InvariantCulture;
                Assert.Equal("zh", localization.CurrentLanguageCode);

                localization.SetupWithFallbacks();
                Assert.Equal("en", localization.CurrentLanguageCode);
            }
            finally
            {
                CultureInfo.CurrentUICulture = originalCulture;
                directory.Delete(recursive: true);
            }
        }
    }
}
