"""R5: the Image repository serves both /chunks (MUCA) and /images (baseline),
so the baseline uses the same server. Kept for backward compatibility."""
from Image_Repository_ver2 import main

if __name__ == "__main__":
    main()
