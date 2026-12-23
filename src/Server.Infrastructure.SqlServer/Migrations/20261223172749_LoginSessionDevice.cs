using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace PsTotp.Server.Infrastructure.SqlServer.Migrations
{
    /// <inheritdoc />
    public partial class LoginSessionDevice : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "DeviceId",
                table: "LoginSessions");

            migrationBuilder.AddColumn<string>(
                name: "DeviceJson",
                table: "LoginSessions",
                type: "nvarchar(max)",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "DeviceJson",
                table: "LoginSessions");

            migrationBuilder.AddColumn<Guid>(
                name: "DeviceId",
                table: "LoginSessions",
                type: "uniqueidentifier",
                nullable: true);
        }
    }
}
