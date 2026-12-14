using Crypto.Client.Api;
using Crypto.Client.ConsoleUi;

Console.OutputEncoding = System.Text.Encoding.UTF8;
Console.InputEncoding = System.Text.Encoding.UTF8;

string defaultAddress = Environment.GetEnvironmentVariable("CRYPTO_SERVER_URL")
    ?? "http://localhost:5000";
Console.WriteLine("Клиент курсового проекта по криптографии.");
Console.WriteLine("Для работы сначала запустите Crypto.Server в отдельном терминале.");
Console.Write($"Адрес сервера [{defaultAddress}]: ");
string? enteredAddress = Console.ReadLine();
string addressText = string.IsNullOrWhiteSpace(enteredAddress)
    ? defaultAddress
    : enteredAddress.Trim();

if (!Uri.TryCreate(addressText, UriKind.Absolute, out Uri? serverAddress)
    || (serverAddress.Scheme != Uri.UriSchemeHttp && serverAddress.Scheme != Uri.UriSchemeHttps))
{
    Console.WriteLine("Некорректный адрес. Требуется абсолютный HTTP- или HTTPS-адрес.");
    return;
}

if (serverAddress.Scheme == Uri.UriSchemeHttp
    && !serverAddress.IsLoopback)
{
    Console.WriteLine("ВНИМАНИЕ: соединение использует HTTP без TLS. Не передавайте пароль и токен по недоверенной сети.");
}

using var cancellationSource = new CancellationTokenSource();
Console.CancelKeyPress += (_, eventArgs) =>
{
    eventArgs.Cancel = true;
    cancellationSource.Cancel();
};

try
{
    using var apiClient = new CryptoApiClient(serverAddress);
    await new ClientMenu(apiClient).RunAsync(cancellationSource.Token);
}
catch (OperationCanceledException)
{
    Console.WriteLine("Работа клиента прервана.");
}
catch (HttpRequestException exception)
{
    Console.WriteLine($"Не удалось подключиться к серверу: {exception.Message}");
}
catch (Exception exception)
{
    Console.WriteLine($"Критическая ошибка клиента: {exception.Message}");
}

Console.WriteLine("Клиент завершил работу.");
