using System.Globalization;
using System.Text;
using Crypto.Client.Security;

namespace Crypto.Client.ConsoleUi;

internal static class ConsoleInput
{
    public static string ReadRequired(string prompt)
    {
        while (true)
        {
            System.Console.Write(prompt);
            string? value = System.Console.ReadLine();
            if (!string.IsNullOrWhiteSpace(value))
            {
                return value.Trim();
            }

            System.Console.WriteLine("Значение не должно быть пустым.");
        }
    }

    public static string ReadSecret(string prompt)
    {
        System.Console.Write(prompt);
        if (System.Console.IsInputRedirected)
        {
            return System.Console.ReadLine() ?? string.Empty;
        }

        var buffer = new StringBuilder(128);
        while (true)
        {
            ConsoleKeyInfo key = System.Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
            {
                System.Console.WriteLine();
                return buffer.ToString();
            }

            if (key.Key == ConsoleKey.Backspace)
            {
                if (buffer.Length > 0)
                {
                    buffer.Length--;
                    System.Console.Write("\b \b");
                }

                continue;
            }

            if (!char.IsControl(key.KeyChar))
            {
                buffer.Append(key.KeyChar);
                System.Console.Write('*');
            }
        }
    }

    public static byte[] ReadHexKey(int keySizeBits)
    {
        while (true)
        {
            string value = ReadSecret($"Введите ключ {keySizeBits} бит в HEX (ввод скрыт): ");
            try
            {
                return KeyHex.Parse(value, keySizeBits);
            }
            catch (FormatException exception)
            {
                System.Console.WriteLine(exception.Message);
            }
        }
    }

    public static T ReadEnumChoice<T>(string title) where T : struct, Enum
    {
        T[] values = Enum.GetValues<T>();
        System.Console.WriteLine(title);
        for (int index = 0; index < values.Length; index++)
        {
            System.Console.WriteLine($"  {index + 1}. {values[index]}");
        }

        while (true)
        {
            System.Console.Write("Выберите номер: ");
            string? input = System.Console.ReadLine();
            if (int.TryParse(input, NumberStyles.None, CultureInfo.InvariantCulture, out int choice)
                && choice >= 1 && choice <= values.Length)
            {
                return values[choice - 1];
            }

            System.Console.WriteLine("Некорректный номер.");
        }
    }

    public static int ReadKeySize()
    {
        System.Console.WriteLine("Размер ключа:");
        System.Console.WriteLine("  1. 128 бит (16 байт)");
        System.Console.WriteLine("  2. 192 бита (24 байта)");
        System.Console.WriteLine("  3. 256 бит (32 байта)");

        while (true)
        {
            System.Console.Write("Выберите номер: ");
            switch (System.Console.ReadLine()?.Trim())
            {
                case "1": return 128;
                case "2": return 192;
                case "3": return 256;
                default: System.Console.WriteLine("Введите 1, 2 или 3."); break;
            }
        }
    }

    public static int ReadPositiveInt(string prompt, int defaultValue)
    {
        while (true)
        {
            System.Console.Write($"{prompt} [{defaultValue}]: ");
            string? input = System.Console.ReadLine();
            if (string.IsNullOrWhiteSpace(input))
            {
                return defaultValue;
            }

            if (int.TryParse(input, NumberStyles.None, CultureInfo.InvariantCulture, out int value) && value > 0)
            {
                return value;
            }

            System.Console.WriteLine("Введите положительное целое число.");
        }
    }

    public static bool Confirm(string prompt)
    {
        System.Console.Write($"{prompt} (д/н): ");
        string? answer = System.Console.ReadLine();
        return answer?.Trim().Equals("д", StringComparison.OrdinalIgnoreCase) == true
            || answer?.Trim().Equals("да", StringComparison.OrdinalIgnoreCase) == true
            || answer?.Trim().Equals("y", StringComparison.OrdinalIgnoreCase) == true;
    }
}
