using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace PsTotp.Server.Infrastructure.Sqlite.Migrations
{
    /// <inheritdoc />
    public partial class DeviceChallengeKey : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<byte[]>(
                name: "DeviceChallengeKey",
                table: "WebAuthnCeremonies",
                type: "BLOB",
                nullable: true);

            migrationBuilder.AddColumn<byte[]>(
                name: "DeviceChallengeKey",
                table: "RecoverySessions",
                type: "BLOB",
                nullable: true);

            migrationBuilder.AddColumn<byte[]>(
                name: "DeviceChallengeKey",
                table: "PasswordResetSessions",
                type: "BLOB",
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "DeviceProven",
                table: "PasswordResetSessions",
                type: "INTEGER",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<byte[]>(
                name: "DeviceChallengeKey",
                table: "LoginSessions",
                type: "BLOB",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "DeviceChallengeKey",
                table: "WebAuthnCeremonies");

            migrationBuilder.DropColumn(
                name: "DeviceChallengeKey",
                table: "RecoverySessions");

            migrationBuilder.DropColumn(
                name: "DeviceChallengeKey",
                table: "PasswordResetSessions");

            migrationBuilder.DropColumn(
                name: "DeviceProven",
                table: "PasswordResetSessions");

            migrationBuilder.DropColumn(
                name: "DeviceChallengeKey",
                table: "LoginSessions");
        }
    }
}
