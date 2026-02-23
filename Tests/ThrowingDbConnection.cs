using System;
using System.Data;
using System.Data.Common;

public sealed class ThrowingDbConnection : DbConnection
{
    public override string ConnectionString { get; set; } = string.Empty;
    public override string Database => "TestDb";
    public override string DataSource => "TestSource";
    public override string ServerVersion => "1.0";
    public override ConnectionState State => ConnectionState.Closed;

    public override void ChangeDatabase(string databaseName)
    {
        throw new NotSupportedException();
    }

    public override void Close()
    {
    }

    public override void Open()
    {
        throw new InvalidOperationException("Database should not be opened for blocked malicious input.");
    }

    protected override DbTransaction BeginDbTransaction(IsolationLevel isolationLevel)
    {
        throw new NotSupportedException();
    }

    protected override DbCommand CreateDbCommand()
    {
        throw new InvalidOperationException("Command creation should not be reached for blocked malicious input.");
    }
}
