using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace PsTotp.Server.Infrastructure.SqlServer.Migrations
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
                type: "varbinary(max)",
                nullable: true);

            migrationBuilder.AddColumn<byte[]>(
                name: "DeviceChallengeKey",
                table: "RecoverySessions",
                type: "varbinary(max)",
                nullable: true);

            migrationBuilder.AddColumn<byte[]>(
                name: "DeviceChallengeKey",
                table: "PasswordResetSessions",
                type: "varbinary(max)",
                nullable: true);

            migrationBuilder.AddColumn<bool>(
                name: "DeviceProven",
                table: "PasswordResetSessions",
                type: "bit",
                nullable: false,
                defaultValue: false);

            migrationBuilder.AddColumn<byte[]>(
                name: "DeviceChallengeKey",
                table: "LoginSessions",
                type: "varbinary(max)",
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
