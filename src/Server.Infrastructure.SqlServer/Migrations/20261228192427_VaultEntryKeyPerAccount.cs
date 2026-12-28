using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace PsTotp.Server.Infrastructure.SqlServer.Migrations
{
    /// <inheritdoc />
    public partial class VaultEntryKeyPerAccount : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropPrimaryKey(
                name: "PK_VaultEntries",
                table: "VaultEntries");

            migrationBuilder.AddPrimaryKey(
                name: "PK_VaultEntries",
                table: "VaultEntries",
                columns: new[] { "UserId", "Id" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropPrimaryKey(
                name: "PK_VaultEntries",
                table: "VaultEntries");

            migrationBuilder.AddPrimaryKey(
                name: "PK_VaultEntries",
                table: "VaultEntries",
                column: "Id");
        }
    }
}
