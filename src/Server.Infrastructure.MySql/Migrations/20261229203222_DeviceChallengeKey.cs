using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace PsTotp.Server.Infrastructure.MySql.Migrations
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
                type: "longblob",
                nullable: true);

            migrationBuilder.AddColumn<byte[]>(
                name: "DeviceChallengeKey",
                table: "RecoverySessions",
                type: "longblob",
                nullable: true);

            migrationBuilder.AddColumn<byte[]>(
                name: "DeviceChallengeKey",
                table: "PasswordResetSessions",
                type: "longblob",
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "DeviceProven",
                table: "PasswordResetSessions",
                type: "tinyint(1)",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<byte[]>(
                name: "DeviceChallengeKey",
                table: "LoginSessions",
                type: "longblob",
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
