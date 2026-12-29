using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace PsTotp.Server.Infrastructure.SqlServer.Migrations
{
    /// <inheritdoc />
    public partial class DeviceActiveKeyHash : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "ActiveKeyHash",
                table: "Devices",
                type: "nvarchar(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_Devices_UserId_ActiveKeyHash",
                table: "Devices",
                columns: new[] { "UserId", "ActiveKeyHash" },
                unique: true,
                filter: "[ActiveKeyHash] IS NOT NULL");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_Devices_UserId_ActiveKeyHash",
                table: "Devices");

            migrationBuilder.DropColumn(
                name: "ActiveKeyHash",
                table: "Devices");
        }
    }
}
