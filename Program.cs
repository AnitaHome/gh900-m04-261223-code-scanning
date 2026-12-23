using System.Net;
using Microsoft.Data.Sqlite;

var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

const string ConnectionString = "Data Source=users.db";

InitDb(ConnectionString);

var allowedReports = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
{
    ["summary"] = "Monthly Security Summary: 0 critical issues.",
    ["audit"] = "Audit Log Status: All checks passed."
};

app.MapGet("/user", (HttpContext context) =>
{
    var username = context.Request.Query["username"].ToString();
    using var conn = new SqliteConnection(ConnectionString);
    conn.Open();
    using var cmd = conn.CreateCommand();
    // 安全寫法：使用參數化查詢防止 SQL Injection
    cmd.CommandText = "SELECT id, username, role FROM users WHERE username = $username";
    cmd.Parameters.AddWithValue("$username", username);

    using var reader = cmd.ExecuteReader();
    if (!reader.Read())
    {
        return Results.NotFound(new { error = "User not found" });
    }

    return Results.Ok(new
    {
        id = reader.GetInt32(0),
        username = reader.GetString(1),
        role = reader.GetString(2)
    });
});

app.MapGet("/report", (HttpContext context) =>
{
    var reportKey = context.Request.Query["file"].ToString();
    // 安全寫法：透過白名單查詢，避免直接使用外部路徑讀取檔案
    if (!allowedReports.TryGetValue(reportKey, out var content))
    {
        return Results.NotFound(new { error = "Report not found" });
    }

    return Results.Text(content);
});

app.MapGet("/greet", async (HttpContext context) =>
{
    var name = context.Request.Query["name"].ToString();
    // 安全寫法：輸出至 HTML 前進行編碼防止 XSS
    var safeName = WebUtility.HtmlEncode(name);
    context.Response.ContentType = "text/html; charset=utf-8";
    await context.Response.WriteAsync($"<h1>Hello, {safeName}!</h1>");
});

app.Run();

static void InitDb(string connectionString)
{
    using var conn = new SqliteConnection(connectionString);
    conn.Open();
    using var cmd = conn.CreateCommand();
    cmd.CommandText = "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, role TEXT)";
    cmd.ExecuteNonQuery();
}
