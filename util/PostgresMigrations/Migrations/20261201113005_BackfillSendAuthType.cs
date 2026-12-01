using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Bit.PostgresMigrations.Migrations;

/// <inheritdoc />
public partial class BackfillSendAuthType : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.Sql(@"
                UPDATE ""Send""
                SET ""AuthType"" = CASE WHEN TRIM(""Password"") <> '' THEN 1 ELSE 0 END
                WHERE ""AuthType"" IS NULL
                  AND (TRIM(""Password"") <> '' OR TRIM(""Emails"") <> '');
            ");
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
    }
}
