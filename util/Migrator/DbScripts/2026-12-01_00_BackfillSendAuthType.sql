-- ========================================
-- Dependency Validation
-- ========================================
IF COL_LENGTH('[dbo].[Send]', 'AuthType') IS NULL
BEGIN
    RAISERROR('AuthType column does not exist on Send. The 2025-12-18_00 migration must be deployed first.', 16, 1);
    RETURN;
END;
GO

-- ========================================
-- Backfill AuthType for Sends saved before the column existed
-- ========================================
-- Matches SendAuthenticationQuery: a stored password wins over an email list.
-- Sends with neither keep a NULL AuthType, which means no authentication.
DECLARE @BatchSize INT = 2000;
DECLARE @RowsAffected INT = 1;

WHILE @RowsAffected > 0
BEGIN
    UPDATE TOP (@BatchSize) [dbo].[Send]
    SET [AuthType] = CASE
            WHEN LTRIM(RTRIM([Password])) <> '' THEN 1 -- AuthType.Password
            ELSE 0                                     -- AuthType.Email
        END
    WHERE [AuthType] IS NULL
      AND (LTRIM(RTRIM([Password])) <> '' OR LTRIM(RTRIM([Emails])) <> '');

    SET @RowsAffected = @@ROWCOUNT;
    WAITFOR DELAY '00:00:00.100'
END
GO
