use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("us_privacy_opt_outs", |table| {
            table.id();
            // String keys: subjects may use int, UUID or ULID primary keys.
            table.string("subject_type").nullable();
            table.string("subject_id").nullable();
            // Visitors without an account (cookie or browser signal).
            table.string("anonymous_id").length(64).nullable();
            table.string("right").length(30);
            table.string("action").length(10);
            table.string("state").length(2).nullable();
            table.string("source").length(100).nullable();
            table.string("ip_address").length(45).nullable();
            table.text("user_agent").nullable();
            table.json("metadata").nullable();
            table.timestamp("created_at");
            table.index(["subject_type", "subject_id", "right"]);
            table.index(["anonymous_id", "right"]);
        })
        .await
}
