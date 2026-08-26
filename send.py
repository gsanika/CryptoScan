from database import (
    SessionLocal,
    Repository,
)


DEMO_PATH = "tests/sample_repo"


def main():

    db = SessionLocal()

    try:

        existing = (
            db.query(Repository)
            .filter(
                Repository.name == "demo-repo"
            )
            .first()
        )

        if existing:

            print(
                f"Demo repository already exists."
            )

            print(
                f"repoId = {existing.id}"
            )

            print(
                f"path = {existing.path}"
            )

            return

        repo = Repository(
            name="demo-repo",
            path=DEMO_PATH,
        )

        db.add(repo)
        db.commit()
        db.refresh(repo)

        print(
            "Demo repository created."
        )

        print(
            f"repoId = {repo.id}"
        )

        print(
            f"path = {repo.path}"
        )

    finally:

        db.close()


if __name__ == "__main__":
    main()