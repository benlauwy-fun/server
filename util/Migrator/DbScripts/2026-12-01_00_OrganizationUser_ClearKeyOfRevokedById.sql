-- Key regeneration keeps revoked memberships (cleared org key) instead of deleting them
CREATE OR ALTER PROCEDURE [dbo].[OrganizationUser_ClearKeyOfRevokedById]
    @Id UNIQUEIDENTIFIER,
    @RevisionDate DATETIME2(7)
AS
BEGIN
    SET NOCOUNT ON

    UPDATE
        [dbo].[OrganizationUser]
    SET
        [Key] = NULL,
        -- A restore must not return the user to Confirmed without an org key
        [StatusNew] = CASE WHEN [StatusNew] IS NULL OR [StatusNew] = 2 THEN 1 ELSE [StatusNew] END,
        [RevisionDate] = @RevisionDate
    WHERE
        [Id] = @Id
        AND [Status] = -1 -- Revoked
END
GO
