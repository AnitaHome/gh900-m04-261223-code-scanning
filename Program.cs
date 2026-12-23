using Microsoft.Data.Sqlite;

var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

const string ConnectionString = "Data Source=users.db";

InitDb(ConnectionString);

app.MapGet("/user", (HttpContext context) =>
{
    var username = context.Request.Query["username"].ToString();
    using var conn = new SqliteConnection(ConnectionString);
    conn.Open();
    using var cmd = conn.CreateCommand();
    // 刻意引入漏洞 1：直接拼接使用者輸入導致 SQL Injection（CWE-89）
    cmd.CommandText = "SELECT id, username, role FROM users WHERE username = '" + username + "'";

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
    var fileName = context.Request.Query["file"].ToString();
    // 刻意引入漏洞 2：未驗證外部路徑直接讀取檔案導致 Path Traversal（CWE-22）
    var filePath = Path.Combine("reports", fileName);
    var content = File.ReadAllText(filePath);
    return Results.Text(content);
});

app.MapGet("/greet", async (HttpContext context) =>
{
    var name = context.Request.Query["name"].ToString();
    // 刻意引入漏洞 3：未經編碼直接寫入 HTML 回應導致 Reflected XSS（CWE-79）
    context.Response.ContentType = "text/html; charset=utf-8";
    await context.Response.WriteAsync("<h1>Hello, " + name + "!</h1>");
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
