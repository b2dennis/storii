namespace Storii.Core;

/// <summary>Card checks, as internal/vault/card.go (shared cases: testdata/cards.json).</summary>
public static class Card
{
    public static string Digits(string number) => new(number.Where(char.IsAsciiDigit).ToArray());

    public static string Brand(string number)
    {
        var d = Digits(number);
        int P(int n) => d.Length >= n ? int.Parse(d[..n], System.Globalization.CultureInfo.InvariantCulture) : -1;
        if (P(2) is 34 or 37) return "amex";
        if (P(3) is >= 300 and <= 305 || P(2) is 36 or 38) return "diners";
        if (P(4) is >= 3528 and <= 3589) return "jcb";
        if (P(1) == 4) return "visa";
        if (P(2) is >= 51 and <= 55 || P(4) is >= 2221 and <= 2720) return "mastercard";
        if (P(4) == 6011 || P(2) == 65 || P(3) is >= 644 and <= 649) return "discover";
        if (P(2) == 62) return "unionpay";
        if (P(4) is 5018 or 5020 or 5038 or 5893 or 6304 or 6759 or 6761 or 6762 or 6763 or 604) return "maestro";
        return "";
    }

    public static string DisplayBrand(string number) => Brand(number) switch
    {
        "amex" => "American Express",
        "jcb" => "JCB",
        "unionpay" => "UnionPay",
        "" => "",
        var b => char.ToUpperInvariant(b[0]) + b[1..],
    };

    public static bool Valid(string number)
    {
        var d = Digits(number);
        if (d.Length is < 12 or > 19) return false;
        var sum = 0;
        for (var i = 0; i < d.Length; i++)
        {
            var n = d[d.Length - 1 - i] - '0';
            if (i % 2 == 1) { n *= 2; if (n > 9) n -= 9; }
            sum += n;
        }
        return sum % 10 == 0;
    }

    public static string Masked(string number)
    {
        var d = Digits(number);
        return "•••• " + (d.Length > 4 ? d[^4..] : d);
    }

    /// <summary>"12/29", "1/30", "12/2029" or "1229" as "MM/YY"; "" if not a valid month.</summary>
    public static string NormalizeExpiry(string input)
    {
        var s = input.Trim().Replace(" ", "");
        string m, y;
        var slash = s.IndexOf('/');
        if (slash >= 0) { m = s[..slash]; y = s[(slash + 1)..]; }
        else if (s.Length is 4 or 6) { m = s[..2]; y = s[2..]; }
        else return "";
        if (y.Length == 4) y = y[2..];
        if (!int.TryParse(m, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var mi) ||
            y.Length != 2 || !y.All(char.IsAsciiDigit) || mi is < 1 or > 12) return "";
        return $"{mi:00}/{y}";
    }
}
