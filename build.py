import os
import sys

def main():
    print("Building configuration...")
    root_dir = os.path.dirname(os.path.abspath(__file__))
    env_path = os.path.join(root_dir, ".env")
    config_path = os.path.join(root_dir, "config.js")

    # Default fallback values
    api_key = "your_google_safe_browsing_api_key_here"

    # Read .env if it exists
    if os.path.exists(env_path):
        with open(env_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if "=" in line:
                    key, val = line.split("=", 1)
                    if key.strip() == "GOOGLE_SAFE_BROWSING_API_KEY":
                        api_key = val.strip().strip("'").strip('"')
                        break

    # Write the config.js file
    config_content = f"""// Generated automatically by build.py. Do not modify directly.
// This configuration script assigns values to self.CONFIG to ensure availability in
// both Chrome MV3 Service Workers (using importScripts) and Firefox MV2 Background scripts.
self.CONFIG = {{
    GOOGLE_SAFE_BROWSING_API_KEY: "{api_key}"
}};
"""
    with open(config_path, "w", encoding="utf-8") as f:
        f.write(config_content)
    
    print(f"Successfully generated config.js at {config_path}")

if __name__ == "__main__":
    main()
