using System.Security.Cryptography;
using Storii.Core;
using Windows.Security.Credentials;
using Windows.Security.Cryptography;

namespace Storii.App;

/// <summary>Quick unlock with Windows Hello. Hello keeps an RSA key in the TPM (or software) and signs only after a face,
/// fingerprint or PIN check. Its PKCS#1 v1.5 signature over a fixed random challenge is deterministic, so hashing it
/// gives a key that only a Hello check can recreate; that key seals the vault key in app.json.</summary>
static class Hello
{
    static string Name(string account) => "storii " + account;

    public static async Task<bool> Available()
    {
        // IsSupportedAsync is true on any PC that could use Hello; the consent check also knows whether a PIN,
        // face or fingerprint is actually set up for this user.
        try
        {
            return await KeyCredentialManager.IsSupportedAsync()
                && await Windows.Security.Credentials.UI.UserConsentVerifier.CheckAvailabilityAsync() == Windows.Security.Credentials.UI.UserConsentVerifierAvailability.Available;
        }
        catch (Exception) { return false; }
    }

    static async Task<byte[]> Derive(KeyCredential cred, byte[] challenge)
    {
        var s = await cred.RequestSignAsync(CryptographicBuffer.CreateFromByteArray(challenge));
        if (s.Status != KeyCredentialStatus.Success) throw new StoriiException(Message(s.Status));
        CryptographicBuffer.CopyToByteArray(s.Result, out var sig);
        return SHA256.HashData(sig);
    }

    static string Message(KeyCredentialStatus s) => s switch
    {
        KeyCredentialStatus.UserCanceled => "Windows Hello was cancelled.",
        KeyCredentialStatus.NotFound => "Windows Hello doesn't know this vault any more. Unlock with the master password and turn it on again.",
        KeyCredentialStatus.UserPrefersPassword => "Unlock with the master password.",
        KeyCredentialStatus.SecurityDeviceLocked => "Windows Hello is locked. Try again later or use the master password.",
        _ => "Windows Hello didn't work (" + s + ").",
    };

    public static async Task Enable(string account, byte[] vaultKey)
    {
        var r = await KeyCredentialManager.RequestCreateAsync(Name(account), KeyCredentialCreationOption.ReplaceExisting);
        if (r.Status != KeyCredentialStatus.Success) throw new StoriiException(Message(r.Status));
        var challenge = Crypto.RandomBytes(32);
        var key = await Derive(r.Credential, challenge);
        // The same signature twice, or the key isn't deterministic on this machine and unlocking would never work.
        var again = await Derive(r.Credential, challenge);
        if (!key.AsSpan().SequenceEqual(again))
            throw new StoriiException("Windows Hello on this PC can't be used to unlock storii.");
        var s = App.Current.Settings;
        s.Hello = new AppSettings.HelloKey { Account = account, Challenge = Convert.ToBase64String(challenge), Sealed = Crypto.Seal(key, vaultKey, "storii:hello:" + account) };
        s.Save();
    }

    public static bool Enabled(string account) => App.Current.Settings.Hello?.Account == account;

    public static async Task<byte[]> Unlock(string account)
    {
        var h = App.Current.Settings.Hello ?? throw new StoriiException("Windows Hello isn't set up.");
        var r = await KeyCredentialManager.OpenAsync(Name(account));
        if (r.Status != KeyCredentialStatus.Success) throw new StoriiException(Message(r.Status));
        var key = await Derive(r.Credential, Convert.FromBase64String(h.Challenge));
        try { return Crypto.Open(key, h.Sealed, "storii:hello:" + account); }
        catch (DecryptionException) { throw new StoriiException("Windows Hello gave a different key. Unlock with the master password and turn it on again."); }
    }

    public static async Task Disable(string account)
    {
        var s = App.Current.Settings;
        s.Hello = null;
        s.Save();
        try { await KeyCredentialManager.DeleteAsync(Name(account)); } catch (Exception) { }
    }
}
