
from pymongo import MongoClient

client = MongoClient("mongodb://localhost:27017/")
collection = client["iot23_bigdata"]["conn_flows_partie_a"]

# Uniformiser l'etiquette benign en Benign
result = collection.update_many(
    {"label": "benign"},
    {"$set": {"label": "Benign"}}
)

print("Documents corriges :", result.modified_count)

# Verifier la repartition
print("\nRepartition finale :")

pipeline = [
    {
        "$group": {
            "_id": "$label",
            "total": {"$sum": 1}
        }
    },
    {
        "$sort": {"_id": 1}
    }
]

for document in collection.aggregate(pipeline):
    print(document["_id"], ":", document["total"])

client.close()
