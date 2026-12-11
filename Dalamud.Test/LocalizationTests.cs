using System.Globalization;
using System.IO;
using System.Reflection;
using Dalamud.Configuration.Internal;
using Xunit;

namespace Dalamud.Test;

public class LocalizationTests
{
    private readonly Localization localization;
    private          string?      currentLangCode;

    public LocalizationTests()
    {
        var workingDir = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location)!;
        this.localization                     =  new Localization(workingDir, "dalamud_");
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
        var directory       = Directory.CreateTempSubdirectory();
        var originalCulture = CultureInfo.CurrentUICulture;

        try
        {
            File.WriteAllText(Path.Combine(directory.FullName, "dalamud_zh.json"), """{"TestKey":{"message":"Localized text"}}""");
            var sut = new Localization(directory.FullName, "dalamud_");
            CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("zh-CN");
            sut.SetupWithUiCulture();

            CultureInfo.CurrentUICulture = CultureInfo.InvariantCulture;
            Assert.Equal("zh", sut.CurrentLanguageCode);

            sut.SetupWithFallbacks();
            Assert.Equal("en", sut.CurrentLanguageCode);
        }
        finally
        {
            CultureInfo.CurrentUICulture = originalCulture;
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void SetupWithLangCode_NormalizesCaseAndFallsBackOnMissingFile()
    {
        var directory = Directory.CreateTempSubdirectory();

        try
        {
            File.WriteAllText(Path.Combine(directory.FullName, "dalamud_zh.json"), """{"TestKey":{"message":"Localized text"}}""");
            var     sut              = new Localization(directory.FullName, "dalamud_");
            string? notifiedLangCode = null;
            sut.LocalizationChanged += code => notifiedLangCode = code;

            sut.SetupWithLangCode(" ZH ");
            Assert.Equal("zh", sut.CurrentLanguageCode);
            Assert.Equal("zh", notifiedLangCode);

            sut.SetupWithLangCode("ja");
            Assert.Equal("en",                         sut.CurrentLanguageCode);
            Assert.Equal(CultureInfo.InvariantCulture, sut.DalamudLanguageCultureInfo);
            Assert.Equal("en",                         notifiedLangCode);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void ApplyLanguagePreference_UpdatesConfigurationBeforeNotification()
    {
        var directory       = Directory.CreateTempSubdirectory();
        var originalCulture = CultureInfo.CurrentUICulture;

        try
        {
            File.WriteAllText(Path.Combine(directory.FullName, "dalamud_zh.json"), """{"TestKey":{"message":"Localized text"}}""");
            var     sut              = new Localization(directory.FullName, "dalamud_");
            var     config           = new DalamudConfiguration();
            string? notifiedLangCode = null;
            string? observedOverride = null;
            sut.LocalizationChanged += code =>
            {
                notifiedLangCode = code;
                observedOverride = config.LanguageOverride;
            };

            sut.ApplyLanguagePreference(config, " ZH ");
            Assert.Equal("zh", notifiedLangCode);
            Assert.Equal("zh", observedOverride);

            CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("zh-CN");
            sut.ApplyLanguagePreference(config, null);
            Assert.Null(observedOverride);
            Assert.Equal("zh", sut.CurrentLanguageCode);
        }
        finally
        {
            CultureInfo.CurrentUICulture = originalCulture;
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public void TryNormalizeSupportedLanguageCode_HandlesValidAndInvalidInputs()
    {
        Assert.True(Localization.TryNormalizeSupportedLanguageCode("en", out var en));
        Assert.Equal("en", en);

        Assert.True(Localization.TryNormalizeSupportedLanguageCode("EN", out var upperEn));
        Assert.Equal("en", upperEn);

        Assert.True(Localization.TryNormalizeSupportedLanguageCode(" zh ", out var zh));
        Assert.Equal("zh", zh);

        Assert.False(Localization.TryNormalizeSupportedLanguageCode(null, out var nullResult));
        Assert.Equal(string.Empty, nullResult);

        Assert.False(Localization.TryNormalizeSupportedLanguageCode(string.Empty, out var emptyResult));
        Assert.Equal(string.Empty, emptyResult);

        Assert.False(Localization.TryNormalizeSupportedLanguageCode("   ", out var whitespaceResult));
        Assert.Equal(string.Empty, whitespaceResult);

        Assert.False(Localization.TryNormalizeSupportedLanguageCode("invalid", out var invalidResult));
        Assert.Equal(string.Empty, invalidResult);
    }
}
