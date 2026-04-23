from db_manager import DBHandler


def clean_database():
    print("🧹 Initializing database cleanup...")
    try:
        db = DBHandler()

        # מחיקת כל הרשומות מכל הטבלאות (Collections)
        db.traffic_collection.delete_many({})
        db.threats_collection.delete_many({})
        db.whitelist_collection.delete_many({})

        print("✅ DB Cleaned completely. All traffic logs, threats, and dynamic whitelists have been erased.")
    except Exception as e:
        print(f"❌ Failed to clean database: {e}")


if __name__ == "__main__":
    clean_database()