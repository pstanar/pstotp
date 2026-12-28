using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace PsTotp.Server.Infrastructure.MySql.Migrations
{
    /// <inheritdoc />
    public partial class VaultEntryKeyPerAccount : Migration
    {
        // Written by hand: the provider generates no SQL at all for DropPrimaryKey and AddPrimaryKey, without a warning.
        // One statement, so that the table is never without a key.

        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("ALTER TABLE `VaultEntries` DROP PRIMARY KEY, ADD PRIMARY KEY (`UserId`, `Id`);");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("ALTER TABLE `VaultEntries` DROP PRIMARY KEY, ADD PRIMARY KEY (`Id`);");
        }
    }
}
