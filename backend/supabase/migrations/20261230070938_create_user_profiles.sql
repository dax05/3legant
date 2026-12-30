
-- ============================================================
-- 3legant: User Profiles
-- Migration: 20261230070938_create_user_profiles.sql
-- ============================================================

-- 1. User profile table
CREATE TABLE public.user_profiles (
    id UUID PRIMARY KEY
        REFERENCES auth.users (id)
        ON DELETE CASCADE,

    first_name TEXT NOT NULL,
    last_name TEXT,
    phone TEXT,
    avatar_path TEXT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
    deleted_at TIMESTAMPTZ NULL DEFAULT NULL,



    -- Names cannot be empty or whitespace-only.
    CONSTRAINT user_profiles_first_name_not_empty
        CHECK (pg_catalog.btrim(first_name) <> ''),

    CONSTRAINT user_profiles_last_name_not_empty
        CHECK (
            last_name IS NULL
            OR pg_catalog.btrim(last_name) <> ''
        ),

    -- Store phone numbers in normalized international format.
    CONSTRAINT user_profiles_phone_format
        CHECK (
            phone IS NULL
            OR phone ~ '^\+[1-9][0-9]{7,14}$'
        ),

    -- Avatar objects must belong to this user's folder.
    CONSTRAINT user_profiles_avatar_path_valid
    CHECK (
        avatar_path IS NULL
        OR (
            pg_catalog.left(
                avatar_path,
                pg_catalog.length(id::TEXT) + 1
            ) = id::TEXT || '/'
            AND pg_catalog.length(avatar_path) >
                pg_catalog.length(id::TEXT) + 1
            AND pg_catalog.strpos(avatar_path, '..') = 0
            AND pg_catalog.strpos(avatar_path, '//') = 0
        )
    )
);

COMMENT ON TABLE public.user_profiles IS
    'Application-level profile information associated with Supabase Auth users.';

COMMENT ON COLUMN public.user_profiles.avatar_path IS
    'Object path inside the private user-avatars storage bucket, prefixed by the user UUID.';


-- 2. Automatically maintain updated_at
CREATE OR REPLACE FUNCTION public.set_updated_at()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = ''
AS $$
BEGIN
    NEW.updated_at := pg_catalog.now();
    RETURN NEW;
END;
$$;

CREATE TRIGGER set_user_profiles_updated_at
BEFORE UPDATE ON public.user_profiles
FOR EACH ROW
EXECUTE FUNCTION public.set_updated_at();


-- 3. Automatically create a profile after Auth signup
CREATE OR REPLACE FUNCTION public.handle_new_user()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    profile_first_name TEXT;
    profile_last_name TEXT;
    profile_phone TEXT;
BEGIN
    profile_first_name :=
        NULLIF(
            pg_catalog.btrim(
                NEW.raw_user_meta_data ->> 'first_name'
            ),
            ''
        );

    profile_last_name :=
        NULLIF(
            pg_catalog.btrim(
                NEW.raw_user_meta_data ->> 'last_name'
            ),
            ''
        );

    profile_phone :=
        NULLIF(
            pg_catalog.btrim(
                NEW.raw_user_meta_data ->> 'phone'
            ),
            ''
        );

    IF profile_first_name IS NULL THEN
        RAISE EXCEPTION
            'A non-empty first_name is required to create a user profile.';
    END IF;

    INSERT INTO public.user_profiles (
        id,
        first_name,
        last_name,
        phone
    )
    VALUES (
        NEW.id,
        profile_first_name,
        profile_last_name,
        profile_phone
    );

    RETURN NEW;
END;
$$;

CREATE TRIGGER on_auth_user_created
AFTER INSERT ON auth.users
FOR EACH ROW
EXECUTE FUNCTION public.handle_new_user();


-- 4. Enable Row Level Security
ALTER TABLE public.user_profiles
ENABLE ROW LEVEL SECURITY;


-- Customers can view their active profile.
-- Admins can view all profiles, including soft-deleted ones.
CREATE POLICY "Users and admins can view profiles"
ON public.user_profiles
FOR SELECT
TO authenticated
USING (
    (
        (SELECT auth.uid()) = id
        AND deleted_at IS NULL
    )
    OR
    (SELECT auth.jwt() -> 'app_metadata' ->> 'role') = 'ADMIN'
);


-- Customers can update their own active profile.
-- Admins can update any profile.
CREATE POLICY "Users and admins can update profiles"
ON public.user_profiles
FOR UPDATE
TO authenticated
USING (
    (
        (SELECT auth.uid()) = id
        AND deleted_at IS NULL
    )
    OR
    (SELECT auth.jwt() -> 'app_metadata' ->> 'role') = 'ADMIN'
)
WITH CHECK (
    (
        (SELECT auth.uid()) = id
        AND deleted_at IS NULL
    )
    OR
    (SELECT auth.jwt() -> 'app_metadata' ->> 'role') = 'ADMIN'
);

-- 7. Explicit table and column permissions
REVOKE ALL ON TABLE public.user_profiles
FROM PUBLIC, anon, authenticated;

GRANT SELECT
ON TABLE public.user_profiles
TO authenticated;

GRANT UPDATE (
    first_name,
    last_name,
    phone,
    avatar_path
)
ON TABLE public.user_profiles
TO authenticated;

GRANT ALL
ON TABLE public.user_profiles
TO service_role;


-- 8. Restrict direct execution of internal trigger functions
REVOKE ALL ON FUNCTION public.handle_new_user()
FROM PUBLIC, anon, authenticated;

REVOKE ALL ON FUNCTION public.set_updated_at()
FROM PUBLIC, anon, authenticated;
