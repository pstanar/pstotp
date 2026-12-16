using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace PsTotp.Server.Infrastructure.MySql.Migrations
{
    /// <inheritdoc />
    public partial class DropUniqueEnvelopeIndex : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            // MySQL will not drop an index that a foreign key (UserId) needs, so the unique index is replaced by a
            // non-unique one with the same name in a single statement (the net change is the same as on the other providers).
            migrationBuilder.Sql(
                "ALTER TABLE `VaultKeyEnvelopes` DROP INDEX `IX_VaultKeyEnvelopes_UserId_DeviceId_EnvelopeType`, " +
                "ADD INDEX `IX_VaultKeyEnvelopes_UserId_DeviceId_EnvelopeType` (`UserId`, `DeviceId`, `EnvelopeType`);");

            migrationBuilder.AddColumn<string>(
                name: "RecoveryCodeSalt",
                table: "Users",
                type: "longtext",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "FailedVerifyAttempts",
                table: "RegistrationSessions",
                type: "int",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.AddColumn<int>(
                name: "FailedVerifyAttempts",
                table: "PasswordResetSessions",
                type: "int",
                nullable: false,
                defaultValue: 0);

        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql(
                "ALTER TABLE `VaultKeyEnvelopes` DROP INDEX `IX_VaultKeyEnvelopes_UserId_DeviceId_EnvelopeType`, " +
                "ADD UNIQUE INDEX `IX_VaultKeyEnvelopes_UserId_DeviceId_EnvelopeType` (`UserId`, `DeviceId`, `EnvelopeType`);");

            migrationBuilder.DropColumn(
                name: "RecoveryCodeSalt",
                table: "Users");

            migrationBuilder.DropColumn(
                name: "FailedVerifyAttempts",
                table: "RegistrationSessions");

            migrationBuilder.DropColumn(
                name: "FailedVerifyAttempts",
                table: "PasswordResetSessions");

        }
    }
}
