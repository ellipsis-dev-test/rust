//@ compile-flags: --cfg feature="foo" --cfg  feature="bar" --cfg feature="baz"

#![crate_name = "foo"]
#![feature(doc_cfg)]

//==================================================================================================
//@ has 'foo/struct.A.html'
//@ has - '//*[@id="main-content"]/*[@class="item-info"]/*[@class="stab portability"]' \
//    'Available on crate features foo and bar only.'

mod a {
    mod inner {
        pub struct A {}
    }
    #[cfg(feature = "bar")]
    pub use self::inner::A;
}
#[cfg(feature = "foo")]
pub use a::*;

//==================================================================================================
//@ has 'foo/struct.B.html'
//@ has - '//*[@id="main-content"]/*[@class="item-info"]/*[@class="stab portability"]' \
//    'Available on crate features foo and bar and baz only.'

mod b {
    mod inner {
        mod innermost {
            pub struct B {}
        }
        #[cfg(feature = "baz")]
        pub use self::innermost::B;
    }
    #[cfg(feature = "bar")]
    pub use self::inner::*;
}
#[cfg(feature = "foo")]
pub use b::*;

//==================================================================================================
//@ has 'foo/struct.C.html'
//@ has - '//*[@id="main-content"]/*[@class="item-info"]/*[@class="stab portability"]' \
//    'Available on crate features foo and bar and baz only.'

mod c {
    mod inner {
        mod innermost {
            #[cfg(feature = "baz")]
            pub struct C {}
        }
        pub use self::innermost::*;
    }
    #[cfg(feature = "bar")]
    pub use self::inner::*;
}
#[cfg(feature = "foo")]
pub use c::*;
